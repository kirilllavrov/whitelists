#!/usr/bin/env python3
"""Проверка доменов и IP через мобильного оператора (Windows-вариант).

Оригинал — tools/whitelist-probe/probe.py. Отличия:

* DNS запрашивается напрямую UDP-сокетом у заданного resolver, без dig;
* все TCP/UDP-сокеты можно привязать к IP интерфейса модиема (--interface-ip);
* TLS использует curl_cffi с отпечатком Chrome, если пакет установлен.

Запускается обычно через probe.ps1, но работает и самостоятельно:

    python probe.py --input targets.txt --resolver 192.168.8.1 \
        --interface-ip 192.168.8.100 --out result.tsv

Статусы и формат TSV полностью совпадают с Linux-инструментом.
"""

import os
import signal
import sys


def _startup_int(signum, frame):
    # Ctrl+C во время импорта: тихо выходим без traceback.
    sys.stderr.write("\nпрервано (Ctrl+C)\n")
    os._exit(130)


signal.signal(signal.SIGINT, _startup_int)

import argparse
import ipaddress
import random
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor

try:
    from curl_cffi import CurlOpt
    from curl_cffi import requests as browser_requests
    HAVE_BROWSER_TLS = True
except Exception:
    CurlOpt = None
    browser_requests = None
    HAVE_BROWSER_TLS = False

IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
SINK_PREFIXES = ("8.6.112.", "8.47.69.")
SINK_EXACT = {"0.0.0.0", "127.0.0.1", "192.168.8.1"}
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")

RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

STATUS_ORDER = [
    "allow", "allow_tls", "open_http", "http_redirect", "blocked_portal",
    "blocked_dns", "blocked_tls", "blocked_timeout", "blocked_tls_timeout",
    "refused", "no_dns", "dns_error", "error",
]


def is_ipv4(s):
    if not IPV4_RE.match(s):
        return False
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def norm_domain(raw):
    s = raw.strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("#", 1)[0].strip()
    s = s.split("/", 1)[0].split("?", 1)[0]
    s = s.split("@")[-1].split(":", 1)[0].strip().strip(".")
    if not s:
        return ""
    try:
        s.encode("ascii")
    except UnicodeEncodeError:
        try:
            s = s.encode("idna").decode("ascii")
        except Exception:
            return ""
    return s


def _skip_dns_name(data, offset):
    """Пропустить имя в DNS-сообщении, включая сжатие через указатели."""
    while offset < len(data):
        length = data[offset]
        if length & 0xC0 == 0xC0:  # указатель: имя закончилась
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length
    return offset


def dns_query(domain, resolver, timeout, interface_ip=""):
    """Один A-запрос. Возвращает (rcode, адреса).

    rcode — NOERROR/NXDOMAIN/SERVFAIL/REFUSED и т. п. или "", если ответа
    не было. Адреса — все A из ответа, включая заглушки: их отсеет
    probe_tls_only. +noedns не используется: запрос минимальный, как у dig.
    """
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except Exception:
        return "", []
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in ascii_domain.split(".") if label
    ) + b"\x00"

    tid = random.randint(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    packet += qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN

    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if interface_ip:
            sock.bind((interface_ip, 0))
        deadline = time.time() + timeout
        sock.settimeout(timeout)
        sock.sendto(packet, (resolver, 53))
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return "", []
            sock.settimeout(remaining)
            data, _ = sock.recvfrom(4096)
            if len(data) < 12:
                continue
            rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
            if rid != tid:
                continue
            rcode = RCODES.get(flags & 0x0F, "RCODE%d" % (flags & 0x0F))
            offset = 12
            for _ in range(qdcount):
                offset = _skip_dns_name(data, offset)
                offset += 4
            ips = set()
            for _ in range(ancount):
                offset = _skip_dns_name(data, offset)
                if offset + 10 > len(data):
                    break
                rtype, rclass, _, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
                offset += 10
                rdata = data[offset:offset + rdlength]
                offset += rdlength
                if rtype == 1 and rclass == 1 and len(rdata) == 4:
                    ips.add(".".join(str(b) for b in rdata))
            return rcode, sorted(ips)
    except (socket.timeout, OSError, struct.error):
        return "", []
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def resolve_a(domain, resolver, timeout, interface_ip="", attempts=5):
    """До attempts запросов A, до первого ответа с адресами.

    Возвращает (rcode, адреса) последнего запроса. Повтор — при любом
    ответе без адресов: мобильный DNS иногда отвечает пустым NOERROR
    или SERVFAIL и для существующих доменов.
    """
    rcode, ips = "", []
    for i in range(attempts):
        if i:
            time.sleep(0.4)
        rcode, ips = dns_query(domain, resolver, timeout, interface_ip)
        if ips:
            break
    return rcode, ips


def browser_tls_probe(ip, sni, timeout, interface_ip=""):
    """TLS-рукоп handshake с отпечатком Chrome через curl_cffi."""
    t0 = time.time()

    def ms():
        return round((time.time() - t0) * 1000)

    # Тело ответа не читаем: важен только факт рукопожатия.
    curl_opts = {CurlOpt.HTTP_CONTENT_DECODING: 0}
    if interface_ip and hasattr(CurlOpt, "INTERFACE"):
        # На Windows libcurl не поддерживает имя интерфейса — только IP.
        curl_opts[CurlOpt.INTERFACE] = "host!" + interface_ip
    if not is_ipv4(sni):
        curl_opts[CurlOpt.RESOLVE] = ["%s:443:%s" % (sni, ip)]
    kwargs = dict(
        impersonate="chrome",
        verify=False,
        allow_redirects=False,
        timeout=timeout,
        stream=True,
        curl_options=curl_opts,
    )
    try:
        resp = browser_requests.get("https://%s/" % sni, **kwargs)
        resp.close()
        return "allow", ms(), ""
    except Exception as e:
        name = type(e).__name__.lower()
        text = str(e)
        low = text.lower()
        if "timeout" in name or "timed out" in low:
            return "blocked_tls_timeout", ms(), "tls handshake timeout"
        # curl 92 и 16 — HTTP/2-кадры внутри уже установленной TLS-сессии.
        if re.search(r"curl: \((?:16|92)\)", text):
            return "allow", ms(), "TLS ok, HTTP/2 error from server"
        if "reset" in low or "recv failure" in low:
            return "blocked_tls", ms(), text[:90]
        if "refused" in low:
            return "refused", ms(), "connection refused"
        if "closed abruptly" in low or "ssl_error_syscall" in low or "unexpected eof" in low:
            return "blocked_tls", ms(), text[:90]
        if "ssl" in name or "certificate" in name or "tls" in low:
            return "allow_tls", ms(), text[:90]
        if "connect" in low or "connection" in low:
            return "blocked_tls", ms(), text[:90]
        if "content encoding" in low or "unrecognized" in low:
            return "allow", ms(), "server answered, body not decoded"
        return "error", ms(), text[:90]


def tls_probe(ip, sni, timeout, interface_ip=""):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.time()
    sock = None

    def ms():
        return round((time.time() - t0) * 1000)

    def connect():
        if interface_ip:
            return socket.create_connection(
                (ip, 443), timeout=timeout, source_address=(interface_ip, 0)
            )
        return socket.create_connection((ip, 443), timeout=timeout)

    try:
        try:
            sock = connect()
        except ConnectionRefusedError:
            return "refused", ms(), "connection refused"
        except ConnectionResetError:
            return "blocked_tls", ms(), "connection reset"
        except socket.timeout:
            return "blocked_timeout", ms(), "tcp connect timeout"
        except OSError as e:
            return "error", ms(), str(e)[:90]

        if HAVE_BROWSER_TLS:
            sock.close()
            sock = None
            return browser_tls_probe(ip, sni, timeout, interface_ip)

        try:
            ss = ctx.wrap_socket(sock, server_hostname=sni)
            ss.close()
            sock = None
            return "allow", ms(), ""
        except socket.timeout:
            return "blocked_tls_timeout", ms(), "tls handshake timeout"
        except ssl.SSLEOFError:
            return "blocked_tls", ms(), "connection closed before server reply"
        except ssl.SSLError as e:
            return "allow_tls", ms(), str(e)[:90]
        except ConnectionResetError:
            return "blocked_tls", ms(), "connection reset"
        except OSError as e:
            return "error", ms(), str(e)[:90]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def http_probe(ip, host, timeout, portal_host, interface_ip=""):
    """Возвращает (код, location, мс, ошибка)."""
    req = (
        "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) "
        "Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html\r\n"
        "Accept-Language: ru-RU,ru;q=0.9\r\nConnection: close\r\n\r\n" % host
    )
    t0 = time.time()
    sock = None
    try:
        if interface_ip:
            sock = socket.create_connection(
                (ip, 80), timeout=timeout, source_address=(interface_ip, 0)
            )
        else:
            sock = socket.create_connection((ip, 80), timeout=timeout)
        sock.sendall(req.encode())
        data = b""
        while len(data) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data:
                break
        head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
        first = head.split("\r\n", 1)[0].split()
        code = first[1] if len(first) > 1 else ""
        loc = ""
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith("location:"):
                loc = line.split(":", 1)[1].strip()
                break
        return code, loc, round((time.time() - t0) * 1000), ""
    except socket.timeout:
        return "", "", round((time.time() - t0) * 1000), "timeout"
    except ConnectionResetError:
        return "", "", round((time.time() - t0) * 1000), "connection reset"
    except OSError as e:
        return "", "", round((time.time() - t0) * 1000), str(e)[:80]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def is_https_redirect(code, loc):
    return code in ("301", "302", "303", "307", "308") and loc.lower().startswith("https://")


def tls_round(domain, ips, args, stop_on_allow=False, timeout=None, sni=None):
    timeout = args.timeout if timeout is None else timeout
    if sni is None:
        sni = domain
    interface_ip = getattr(args, "interface_ip", "")
    allowed = []
    failed = []
    last = ("error", "", "no attempts")
    for ip in ips:
        st, _, err = tls_probe(ip, sni, timeout, interface_ip)
        if st in ("allow", "allow_tls"):
            allowed.append((ip, st, err))
            if stop_on_allow:
                break
        else:
            failed.append(ip)
            last = (st, ip, err)
    return allowed, failed, last


TERMINAL = ("allow", "allow_tls", "blocked_dns", "blocked_portal")
DNS_RECHECK = ("no_dns", "dns_error")


def probe_tls_only(name, kind, args):
    """Проход 1: DNS, TLS и — если TLS не прошёл — HTTP:80."""
    t0 = time.time()

    def ms():
        return round((time.time() - t0) * 1000)

    sni = args.sni if kind == "ip" else name
    interface_ip = getattr(args, "interface_ip", "")

    if kind == "ip":
        ips = [name]
    else:
        rcode, raw = resolve_a(name, args.resolver, args.dns_timeout, interface_ip)
        if raw and all(any(x.startswith(p) for p in SINK_PREFIXES) or x in SINK_EXACT
                       for x in raw):
            return dict(status="blocked_dns", checked_ip="", ips=" ".join(raw),
                        reason="DNS sinkhole", ms=ms(), tries=1), []
        ips = [x for x in raw if not any(x.startswith(p) for p in SINK_PREFIXES)
               and x not in SINK_EXACT]
        if not ips and rcode in ("NOERROR", "NXDOMAIN"):
            return dict(status="no_dns", checked_ip="", ips="",
                        reason="NXDOMAIN" if rcode == "NXDOMAIN" else "no A records",
                        ms=ms(), tries=1), []
        if not ips:
            return dict(status="dns_error", checked_ip="", ips="",
                        reason="DNS %s" % (rcode or "timeout"), ms=ms(), tries=1), []
        if args.max_ips > 0:
            ips = ips[: args.max_ips]

    allowed, _, last = tls_round(name, ips, args, stop_on_allow=not args.all_ips, sni=sni)
    if allowed:
        if args.all_ips and len(ips) > 1:
            return dict(status="allow", checked_ip=allowed[0][0],
                        allowed=" ".join(x[0] for x in allowed),
                        ips=" ".join(ips), reason="", ms=ms(), tries=1), ips
        ip, st, err = allowed[0]
        return dict(status=st, checked_ip=ip, ips=" ".join(ips), reason=err,
                    ms=ms(), tries=1), ips

    result = dict(status=last[0], checked_ip=last[1], ips=" ".join(ips),
                  reason=last[2], tries=1)
    if args.http80:
        for ip in ips:
            code, loc, _, _ = http_probe(ip, name, args.timeout,
                                         args.portal_host, interface_ip)
            if args.portal_host and args.portal_host in loc:
                result.update(status="blocked_portal", checked_ip=ip,
                              reason="HTTP %s -> %s" % (code, loc))
                break
            if code and code != "000":
                if is_https_redirect(code, loc):
                    result.update(status="http_redirect", checked_ip=ip,
                                  reason="HTTP %s -> %s" % (code, loc))
                else:
                    result.update(status="open_http", checked_ip=ip,
                                  reason="HTTP %s %s" % (code, loc))
                break
    result["ms"] = ms()
    return result, ips


def diagnose(name, kind, prev, ips, args):
    """Проход 2: медленные повторы TLS для неоднозначных отказов."""
    t0 = time.time()
    sni = args.sni if kind == "ip" else name

    def ms():
        return round((time.time() - t0) * 1000)

    for _ in range(max(0, args.retries)):
        allowed, _, _ = tls_round(name, ips, args, stop_on_allow=not args.all_ips,
                                  timeout=args.timeout * 3, sni=sni)
        if allowed:
            if args.all_ips and len(ips) > 1:
                return dict(status="allow", checked_ip=allowed[0][0],
                            allowed=" ".join(x[0] for x in allowed),
                            ips=" ".join(ips), reason="", ms=ms())
            ip, st, err = allowed[0]
            return dict(status=st, checked_ip=ip, ips=" ".join(ips), reason=err, ms=ms())

    return dict(status=prev["status"], checked_ip=prev["checked_ip"],
                ips=prev["ips"], reason=prev["reason"], ms=ms())


CONTROL_FAILED = 3


def control_check(args, attempts=3):
    """Контрольный домен из белого списка должен открыться через интерфейс.

    Если канал не пропускает трафик (раздача отбрасывает ответы, у интерфейса
    модема нет маршрута, пропала сеть), каждая цель получит blocked_* —
    прогон выглядит правдоподобно, но врёт.
    DNS при этом может работать: на него часто отвечает сам модем/телефон.
    """
    interface_ip = getattr(args, "interface_ip", "")
    name = args.control
    what = "контрольный домен %s" % name
    status, detail = "error", ""
    for i in range(attempts):
        if i:
            time.sleep(2)
        rcode, raw = resolve_a(name, args.resolver, args.dns_timeout, interface_ip)
        ips = [x for x in raw if not any(x.startswith(p) for p in SINK_PREFIXES)
               and x not in SINK_EXACT]
        if not ips:
            status = "blocked_dns" if raw else "dns_error"
            detail = "DNS %s у %s" % ("заглушка" if raw else (rcode or "timeout"),
                                       args.resolver)
            continue
        allowed, _, last = tls_round(name, ips, args, stop_on_allow=True, sni=name)
        if allowed:
            ip, st, _ = allowed[0]
            print("== %s: %s (%s)" % (what, st, ip), file=sys.stderr, flush=True)
            return True
        status, detail = last[0], "%s: %s" % (last[1], last[2])
    print("ошибка: %s недоступен через интерфейс %s: %s (%s), попыток: %d.\n"
          "Канал не пропускает трафик — прогон дал бы ложные blocked_* по всем целям.\n"
          "Проверьте модем/раздачу и маршрут через интерфейс; если этот домен\n"
          "не входит в белый список оператора, задайте другой (--control) или\n"
          "отключите проверку (--no-control)."
          % (what, interface_ip or "по умолчанию", status, detail, attempts),
          file=sys.stderr, flush=True)
    return False


def expand_targets(lines, kind, max_cidr):
    """Строка входа: «значение» или «источник<TAB>значение»."""
    out = []
    seen = set()
    for raw in lines:
        s = raw.rstrip("\n")
        source = ""
        if "\t" in s:
            source, s = s.split("\t", 1)
            source = source.strip()
        s = s.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split("#", 1)[0].strip()
        if not s:
            continue
        if "/" in s and CIDR_RE.match(s):
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                continue
            hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
            if len(hosts) > max_cidr:
                print("пропуск %s: больше %d адресов" % (s, max_cidr), file=sys.stderr)
                continue
            for h in hosts:
                key = (str(h), "ip")
                if key in seen:
                    continue
                seen.add(key)
                out.append((str(h), "ip", source))
            continue
        if is_ipv4(s):
            key = (s, "ip")
            if key in seen:
                continue
            seen.add(key)
            out.append((s, "ip", source))
            continue
        if kind == "ips":
            continue
        d = norm_domain(s)
        if d and "." in d:
            key = (d, "domain")
            if key in seen:
                continue
            seen.add(key)
            out.append((d, "domain", source))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="")
    ap.add_argument("--kind", choices=["auto", "domains", "ips"], default="auto")
    ap.add_argument("--resolver", default="192.168.8.1")
    ap.add_argument("--interface-ip", default="",
                    help="локальный IP интерфейса модема: все сокеты привязываются к нему")
    ap.add_argument("--sni", default="gosuslugi.ru")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--dns-timeout", type=float, default=3.0)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--delay", type=float, default=0.3)
    ap.add_argument("--max-ips", type=int, default=0)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--second-pass", dest="second_pass", action="store_true", default=True)
    ap.add_argument("--no-second-pass", dest="second_pass", action="store_false")
    ap.add_argument("--all-ips", dest="all_ips", action="store_true", default=True)
    ap.add_argument("--first-ip", dest="all_ips", action="store_false")
    ap.add_argument("--max-cidr", type=int, default=1024)
    ap.add_argument("--http80", dest="http80", action="store_true", default=True)
    ap.add_argument("--no-http80", dest="http80", action="store_false")
    ap.add_argument("--portal-host", default="access.rt.ru")
    ap.add_argument("--out", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--control", default="gosuslugi.ru",
                    help="домен из белого списка: до прогона он должен открыться "
                         "через интерфейс, иначе прогон не запускается")
    ap.add_argument("--no-control", dest="control", action="store_const", const="")
    ap.add_argument("--control-only", action="store_true",
                    help="только проверить контрольный домен (для doctor)")
    args = ap.parse_args()

    if args.resolver and not is_ipv4(args.resolver):
        print("resolver должен быть IPv4-адресом", file=sys.stderr)
        return 2
    if args.interface_ip and not is_ipv4(args.interface_ip):
        print("--interface-ip должен быть IPv4-адресом", file=sys.stderr)
        return 2

    if args.control_only:
        if not args.control:
            print("--control-only без контрольного домена", file=sys.stderr)
            return 2
        return 0 if control_check(args) else CONTROL_FAILED
    if not args.input:
        print("нужен --input", file=sys.stderr)
        return 2

    with open(args.input, encoding="utf-8") as f:
        targets = expand_targets(f.read().splitlines(), args.kind, args.max_cidr)
    if not targets:
        print("нет целей для проверки", file=sys.stderr)
        return 2

    if args.dry_run:
        text = "".join("%s\t%s\t%s\n" % (source, kind, name)
                       for name, kind, source in targets)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        print("итого целей: %d (из них доменов %d, ip %d)" % (
            len(targets),
            sum(1 for _, k, _ in targets if k == "domain"),
            sum(1 for _, k, _ in targets if k == "ip")), file=sys.stderr)
        return 0

    if args.control and not control_check(args):
        return CONTROL_FAILED

    state = []
    interrupted = False

    def pause():
        if args.delay > 0:
            time.sleep(random.uniform(args.delay * 0.5, args.delay * 1.5))

    def finalize(item, r):
        name, kind, source = item
        r["input"] = name
        r["kind"] = kind
        r["source"] = source
        if not r.get("allowed"):
            r["allowed"] = (r["checked_ip"]
                            if r["status"] in ("allow", "allow_tls") else "")
        if r["status"] not in ("allow", "allow_tls") and r.get("tries", 1) > 1:
            note = "попыток: %d" % r["tries"]
            r["reason"] = ("%s; %s" % (r["reason"], note)) if r["reason"] else note
        return r

    if args.jobs > 1:
        ex = ThreadPoolExecutor(max_workers=args.jobs)
        try:
            def first_paced(item):
                r, ips = probe_tls_only(item[0], item[1], args)
                pause()
                return r, ips
            it = ex.map(first_paced, targets)
            for i, (r, ips) in enumerate(it, 1):
                item = targets[i - 1]
                state.append((item, r, ips))
                print("[1/2] [%d/%d] %s -> %s" % (i, len(targets), item[0], r["status"]),
                      file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            interrupted = True
            print("\nпрервано (Ctrl+C)", file=sys.stderr, flush=True)
            ex.shutdown(wait=False, cancel_futures=True)
        else:
            ex.shutdown(wait=True)
    else:
        try:
            for i, item in enumerate(targets, 1):
                r, ips = probe_tls_only(item[0], item[1], args)
                state.append((item, r, ips))
                print("[1/2] [%d/%d] %s -> %s" % (i, len(targets), item[0], r["status"]),
                      file=sys.stderr, flush=True)
                if i < len(targets):
                    pause()
        except KeyboardInterrupt:
            interrupted = True
            print("\nпрервано (Ctrl+C)", file=sys.stderr, flush=True)

    if not interrupted and args.second_pass and args.retries > 0:
        need = [k for k, (_, r, _) in enumerate(state) if r["status"] not in TERMINAL]
        if need:
            print("== второй проход: %d из %d" % (len(need), len(state)),
                  file=sys.stderr, flush=True)
        try:
            for j, k in enumerate(need, 1):
                item, prev, ips = state[k]
                if prev["status"] in DNS_RECHECK:
                    r, ips = probe_tls_only(item[0], item[1], args)
                else:
                    r = diagnose(item[0], item[1], prev, ips, args)
                r["ms"] += prev["ms"]
                r["tries"] = 2
                state[k] = (item, r, ips)
                print("[2/2] [%d/%d] %s -> %s" % (j, len(need), item[0], r["status"]),
                      file=sys.stderr, flush=True)
                if j < len(need):
                    pause()
        except KeyboardInterrupt:
            interrupted = True
            print("\nпрервано (Ctrl+C)", file=sys.stderr, flush=True)

    results = [finalize(item, r) for item, r, _ in state]

    header = "input\tkind\tstatus\tchecked_ip\tall_ips\treason\tms\tsource\tallowed_ips\n"
    body = "".join(
        "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n" % (
            r["input"], r["kind"], r["status"], r["checked_ip"],
            r["ips"], r["reason"].replace("\t", " ").replace("\n", " "), r["ms"],
            r["source"].replace("\t", " "), r["allowed"].replace("\t", " "))
        for r in results
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(header + body)
    else:
        sys.stdout.write(header + body)

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("\nитого: %d%s" % (len(results),
                            " (прервано, проверено не всё)" if interrupted else ""),
          file=sys.stderr)
    for s in STATUS_ORDER:
        if counts.get(s):
            print("  %-15s %d" % (s, counts[s]), file=sys.stderr)
    if interrupted:
        print("сохранено: %d из %d целей" % (len(results), len(targets)), file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nпрервано (Ctrl+C)", file=sys.stderr)
        sys.exit(130)
