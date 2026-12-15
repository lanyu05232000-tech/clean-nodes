#!/usr/bin/env python3
"""多来源免费节点池 -> 分组固定订阅。
测试局限: VM 直连 TCP 被出口代理拦截,延迟用 HTTP CONNECT 经出口代理实测
(出口->节点,非用户本地延迟),仅作存活与相对排序。家宽/干净判定用 ip-api
hosting/proxy/mobile 字段(入口IP),非出口实测。
"""
import base64, concurrent.futures, json, os, socket, subprocess, time, urllib.parse, urllib.request
import yaml

SOURCES = [
    ("snakem982/proxypool", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml"),
    ("meroseem/acaesub", "https://cdn.jsdelivr.net/gh/meroseem/acaesub@main/output/clash.yaml"),
    ("cheshi888/freesub-v2家宽", "https://cdn.jsdelivr.net/gh/cheshi888/freesub-v2@main/output/residential-clash.yaml"),
    ("F0rc3Run", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/Best-Results/clash.yaml"),
    ("Au1rxx/free-vpn-subscriptions", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml"),
    ("lemonnova/free-clash-nodes", "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/sub/nodes.yaml"),
    ("free18/v2ray", "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml"),
    ("735754647/Free-Nodes", "https://735754647.github.io/Free-Nodes/clash.yaml"),
    ("ghafas/hamyarvpnproxy-sub", "https://ghafas.github.io/hamyarvpnproxy-sub/clash.yaml"),
    ("anaer/Sub", "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"),
    ("ermaozi/get_subscribe", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml"),
]
OUT = os.path.dirname(os.path.abspath(__file__))
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler(urllib.request.getproxies()))

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with OPENER.open(req, timeout=60) as r:
        return r.read().decode("utf-8", "ignore")

def load_nodes():
    nodes, seen, stats = [], set(), {}
    for name, url in SOURCES:
        try:
            data = yaml.safe_load(fetch(url)) or {}
            lst = data.get("proxies") or []
        except Exception as e:
            print(f"source failed {name}: {e}"); stats[name] = 0; continue
        stats[name] = len(lst)
        for p in lst:
            if not isinstance(p, dict) or not p.get("server") or not p.get("port"):
                continue
            try: port = int(p["port"])
            except Exception: continue
            p["port"] = port
            key = (p.get("type"), str(p["server"]).lower(), port,
                   str(p.get("uuid") or p.get("password") or ""))
            if key in seen: continue
            seen.add(key); p["_src"] = name; nodes.append(p)
    print("sources:", stats)
    return nodes

def connect_test(p):
    host, port = str(p["server"]), int(p["port"])
    proxy = urllib.parse.urlparse(os.environ.get("https_proxy") or os.environ.get("http_proxy") or "")
    t0 = time.time()
    try:
        if proxy.hostname:
            s = socket.create_connection((proxy.hostname, proxy.port or 3128), timeout=5)
            auth = ""
            if proxy.username:
                cred = base64.b64encode(f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}".encode()).decode()
                auth = f"Proxy-Authorization: Basic {cred}\r\n"
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
            resp = b""; s.settimeout(6)
            while b"\r\n\r\n" not in resp and len(resp) < 4096:
                c = s.recv(1024)
                if not c: break
                resp += c
            s.close()
            if b" 200" in resp.split(b"\r\n")[0]:
                return p, int((time.time() - t0) * 1000)
            return p, None
        with socket.create_connection((host, port), timeout=3):
            return p, int((time.time() - t0) * 1000)
    except Exception:
        return p, None

def ip_info(ips):
    info = {}
    uniq = [i for i in dict.fromkeys(ips) if i.replace(".", "").isdigit()]
    for i in range(0, len(uniq), 50):
        batch = uniq[i:i+50]
        body = json.dumps([{"query": ip, "fields": "query,hosting,proxy,mobile,country,city,isp"} for ip in batch])
        for attempt in range(3):
            try:
                out = subprocess.run(["curl", "-s", "--max-time", "60", "-X", "POST",
                                      "-H", "Content-Type: application/json", "-d", body,
                                      "http://ip-api.com/batch"], capture_output=True, text=True, timeout=70)
                rows = json.loads(out.stdout)
                for row in rows: info[row["query"]] = row
                break
            except Exception as e:
                print(f"ip-api batch {i} attempt {attempt} failed: {e}")
                time.sleep(4)
        time.sleep(1)
    return info

def to_link(p):
    t, name = p.get("type"), urllib.parse.quote(str(p.get("name", "node")))
    server, port = p["server"], p["port"]
    try:
        if t == "vless":
            q = {"encryption": "none", "type": p.get("network", "tcp")}
            if p.get("tls"): q["security"] = "reality" if p.get("reality-opts") else "tls"
            if p.get("servername"): q["sni"] = p["servername"]
            if p.get("flow"): q["flow"] = p["flow"]
            ro = p.get("reality-opts") or {}
            if ro.get("public-key"): q["pbk"] = ro["public-key"]
            if ro.get("short-id"): q["sid"] = ro["short-id"]
            ws = p.get("ws-opts") or {}
            if ws.get("path"): q["path"] = ws["path"]
            if (ws.get("headers") or {}).get("Host"): q["host"] = ws["headers"]["Host"]
            return f"vless://{p['uuid']}@{server}:{port}?{urllib.parse.urlencode(q)}#{name}"
        if t == "trojan":
            q = {"sni": p["sni"]} if p.get("sni") else {}
            return f"trojan://{urllib.parse.quote(str(p['password']))}@{server}:{port}?{urllib.parse.urlencode(q)}#{name}"
        if t == "ss":
            cred = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode()).decode().rstrip("=")
            return f"ss://{cred}@{server}:{port}#{name}"
        if t == "vmess":
            obj = {"v": "2", "ps": str(p.get("name", "")), "add": server, "port": str(port),
                   "id": p["uuid"], "aid": str(p.get("alterId", 0)), "scy": p.get("cipher", "auto"),
                   "net": p.get("network", "tcp"), "type": "none",
                   "host": ((p.get("ws-opts") or {}).get("headers") or {}).get("Host", ""),
                   "path": (p.get("ws-opts") or {}).get("path", ""),
                   "tls": "tls" if p.get("tls") else "", "sni": p.get("servername", "")}
            return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()
        if t in ("hysteria2", "hy2"):
            q = {}
            if p.get("sni"): q["sni"] = p["sni"]
            if p.get("skip-cert-verify"): q["insecure"] = "1"
            return f"hysteria2://{urllib.parse.quote(str(p['password']))}@{server}:{port}?{urllib.parse.urlencode(q)}#{name}"
    except Exception:
        return None
    return None

def write_sub(filename, proxies, group_name):
    clash = {"port": 7890, "socks-port": 7891, "allow-lan": True, "mode": "rule",
             "log-level": "info", "external-controller": "127.0.0.1:9090",
             "proxies": proxies,
             "proxy-groups": [
                 {"name": "自动测速", "type": "url-test", "url": "http://www.gstatic.com/generate_204",
                  "interval": 300, "tolerance": 50, "proxies": [p["name"] for p in proxies]},
                 {"name": group_name, "type": "select", "proxies": ["自动测速"] + [p["name"] for p in proxies]}],
             "rules": [f"MATCH,{group_name}"]}
    with open(os.path.join(OUT, filename), "w") as f:
        yaml.safe_dump(clash, f, allow_unicode=True, sort_keys=False)
    links = [l for l in (to_link(p) for p in proxies) if l]
    txt = filename.replace(".yaml", ".txt")
    with open(os.path.join(OUT, txt), "w") as f:
        f.write(base64.b64encode("\n".join(links).encode()).decode())
    return len(links)

def _key(p):
    return (p.get("type"), str(p["server"]).lower(), p["port"],
            str(p.get("uuid") or p.get("password") or ""))

def write_merged(named_groups, extra):
    """单文件 clash.yaml: 五组 url-test + 总选择组, 节点去重合并。"""
    merged, name_of, used_names = [], {}, set()
    for _gname, proxies in named_groups:
        for p in proxies:
            k = _key(p)
            if k in name_of:
                continue
            q = dict(p)
            # 去掉组别前缀, 保留国家/属性/延迟; 重名加序号
            base = str(q.get("name", "node")).split(" ", 1)[-1]
            name, i = base, 2
            while name in used_names:
                name = f"{base} ({i})"; i += 1
            used_names.add(name); q["name"] = name
            name_of[k] = name; merged.append(q)
    for p in extra:
        if len(merged) >= 250:
            break
        k = _key(p)
        if k in name_of:
            continue
        q = dict(p)
        base = str(q.get("name", "node")).split(" ", 1)[-1]
        name, i = base, 2
        while name in used_names:
            name = f"{base} ({i})"; i += 1
        used_names.add(name); q["name"] = name
        name_of[k] = name; merged.append(q)
    proxy_groups, group_counts = [], {}
    for gname, proxies in named_groups:
        names = list(dict.fromkeys(name_of[_key(p)] for p in proxies if _key(p) in name_of))
        group_counts[gname] = len(names)
        proxy_groups.append({"name": gname, "type": "url-test",
                             "url": "http://www.gstatic.com/generate_204",
                             "interval": 300, "tolerance": 50, "proxies": names})
    proxy_groups.insert(0, {"name": "总选择", "type": "select",
                            "proxies": [g for g, _ in named_groups] + [p["name"] for p in merged]})
    clash = {"port": 7890, "socks-port": 7891, "allow-lan": True, "mode": "rule",
             "log-level": "info", "external-controller": "127.0.0.1:9090",
             "proxies": merged, "proxy-groups": proxy_groups,
             "rules": ["MATCH,总选择"]}
    with open(os.path.join(OUT, "clash.yaml"), "w") as f:
        yaml.safe_dump(clash, f, allow_unicode=True, sort_keys=False)
    links = [l for l in (to_link(p) for p in merged) if l]
    for txt in ("clash.txt", "v2ray.txt"):
        with open(os.path.join(OUT, txt), "w") as f:
            f.write(base64.b64encode("\n".join(links).encode()).decode())
    return len(merged), len(links), group_counts

COUNTRY_CN = {"Japan": "日本", "United States": "美国", "Hong Kong": "香港", "Singapore": "新加坡",
              "Taiwan": "台湾", "South Korea": "韩国", "Germany": "德国", "Netherlands": "荷兰",
              "United Kingdom": "英国", "France": "法国", "Canada": "加拿大", "Australia": "澳大利亚"}

def main():
    nodes = load_nodes()
    print(f"pool deduped: {len(nodes)}")
    labeled = [p for p in nodes if "家宽" in str(p.get("name", "")) or "住宅" in str(p.get("name", ""))]
    rest = [p for p in nodes if p not in labeled]
    cand = labeled + rest
    print(f"testing {len(cand)} (labeled {len(labeled)})")
    alive, failed = [], []
    with concurrent.futures.ThreadPoolExecutor(32) as ex:
        for p, lat in ex.map(connect_test, cand):
            (alive if lat is not None else failed).append((p, lat) if lat is not None else p)
    print(f"first pass alive {len(alive)}, retrying {len(failed)}")
    with concurrent.futures.ThreadPoolExecutor(32) as ex:
        for p, lat in ex.map(connect_test, failed):
            if lat is not None: alive.append((p, lat))
    print(f"alive: {len(alive)}")
    if len(alive) < 50:
        raise SystemExit("too few alive; keeping old subscription")
    alive.sort(key=lambda x: x[1])
    # ip-api 查: 延迟前800 + 全部家宽标注
    check = alive[:1600] + [(p, l) for p, l in alive[800:] if p in labeled]
    info = ip_info([str(p["server"]) for p, _ in check])
    print(f"ip-api info: {len(info)}")
    recs = []
    for p, lat in alive:
        row = info.get(str(p["server"]), {})
        recs.append({"p": p, "lat": lat, "row": row,
                     "home": row.get("hosting") is False,
                     "clean": row.get("proxy") is False,
                     "labeled": p in labeled})
    def prep(rs, tag):
        out = []
        for i, r in enumerate(rs, 1):
            p = dict(r["p"]); p.pop("_src", None)
            country = COUNTRY_CN.get(r["row"].get("country"), r["row"].get("country") or "")
            city = r["row"].get("city") or ""
            kind = "家宽" if r["home"] else ("移动" if r["row"].get("mobile") else "机房")
            p["name"] = f"{tag} {country}{city} {kind} {p.get('type')} {r['lat']}ms #{i:03d}".strip()
            out.append(p)
        return out
    home_clean = sorted([r for r in recs if r["home"] and r["clean"]], key=lambda r: r["lat"])
    groups = {}
    groups["g1-home-clean.yaml"] = prep(home_clean[:80], "家宽干净组")
    groups["g2-clean.yaml"] = prep(sorted([r for r in recs if r["clean"] and not r["home"]], key=lambda r: r["lat"])[:80], "干净组")
    groups["g3-fast.yaml"] = prep(sorted(recs, key=lambda r: r["lat"])[:80], "速度组")
    groups["g4-fast-clean.yaml"] = prep(sorted([r for r in recs if r["clean"]], key=lambda r: r["lat"])[:80], "速度干净组")
    groups["g5-best.yaml"] = prep(home_clean[:50], "最优组")
    for country_en, fn in [("Japan", "jp.yaml"), ("United States", "us.yaml"), ("Hong Kong", "hk.yaml")]:
        rs = sorted([r for r in recs if r["row"].get("country") == country_en], key=lambda r: r["lat"])[:60]
        if rs: groups[fn] = prep(rs, COUNTRY_CN[country_en] + "组")
    for proto, fn in [(("hysteria2", "hy2"), "hy2.yaml"), (("vless",), "vless.yaml")]:
        rs = sorted([r for r in recs if r["p"].get("type") in proto], key=lambda r: r["lat"])[:60]
        if rs: groups[fn] = prep(rs, proto[0].upper() + "组")
    summary = {}
    for fn, proxies in groups.items():
        n = write_sub(fn, proxies, "手动选择")
        summary[fn] = {"nodes": len(proxies), "v2ray_links": n}
        print(fn, summary[fn])
    # 单文件合并订阅 clash.yaml: 五组 url-test + 总选择, 节点去重约250条
    named_groups = [("家宽干净", groups["g1-home-clean.yaml"]),
                    ("非家宽干净", groups["g2-clean.yaml"]),
                    ("速度快", groups["g3-fast.yaml"]),
                    ("速度快干净", groups["g4-fast-clean.yaml"]),
                    ("最优组", groups["g5-best.yaml"])]
    extra = prep(sorted(recs, key=lambda r: r["lat"]), "补充组")
    n_nodes, n_links, group_counts = write_merged(named_groups, extra)
    summary["clash.yaml"] = {"nodes": n_nodes, "v2ray_links": n_links, "proxy_groups": group_counts}
    print("clash.yaml", summary["clash.yaml"])
    with open(os.path.join(OUT, "cache.json"), "w") as f:
        json.dump([{"p": {k: v for k, v in r["p"].items()}, "lat": r["lat"], "row": r["row"]} for r in recs], f, ensure_ascii=False, default=str)
    report = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
              "sources": [n for n, _ in SOURCES], "pool": len(nodes),
              "tested": len(cand), "alive": len(alive),
              "home_found": len([r for r in recs if r["home"]]),
              "clean_found": len([r for r in recs if r["clean"]]),
              "groups": summary,
              "latency_note": "CONNECT经出口代理延迟,非用户本地延迟"}
    with open(os.path.join(OUT, "report.json"), "w") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print(json.dumps(report, ensure_ascii=False))

if __name__ == "__main__":
    main()
