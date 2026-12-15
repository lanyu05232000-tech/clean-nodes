# clean-nodes 固定订阅

每天自动筛选更新，链接固定不变，内容换新。

## 订阅链接（Clash / FlClash）
- 单链接合并订阅（250条，内含五组 url-test + 总选择组）: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/clash.yaml
  组: 家宽干净 / 非家宽干净 / 速度快 / 速度快干净 / 最优组（速度快干净家宽），在客户端里切换组即可
- 合并总订阅 V2Ray: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/v2ray.txt
- 1 家宽+干净: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/g1-home-clean.yaml
- 2 非家宽但干净: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/g2-clean.yaml
- 3 速度快: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/g3-fast.yaml
- 4 速度快+干净: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/g4-fast-clean.yaml
- 5 速度快+干净+家宽（最优）: https://raw.githubusercontent.com/lanyu05232000-tech/clean-nodes/main/g5-best.yaml
- 日本/美国/香港: jp.yaml / us.yaml / hk.yaml
- Hysteria2/VLESS: hy2.yaml / vless.yaml
（每组另有同名 .txt 为 V2Ray base64 订阅）

## 来源池（11个社区）
snakem982/proxypool, meroseem/acaesub, cheshi888/freesub-v2, F0rc3Run,
Au1rxx/free-vpn-subscriptions, lemonnova/free-clash-nodes, free18/v2ray,
735754647/Free-Nodes, ghafas/hamyarvpnproxy-sub, anaer/Sub, ermaozi/get_subscribe

## 筛选方法与局限
- 连通性: HTTP CONNECT 经出口代理实测（出口->节点延迟，非用户本地延迟）
- 家宽/干净: ip-api 入口IP hosting/proxy/mobile 字段判定，非出口实测
- 公开共享节点，IP可能脏、随时失效，勿登重要账号
