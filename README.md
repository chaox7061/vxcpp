# vxcpp

C++ 原生 VLESS + XHTTP + VLESS Encryption 服务端核心，不依赖 Xray。
适合 Cloudflare CDN 的模式：**stream-up + packet-up**（stream-up 需区域开启 gRPC），
源站明文回源（Flexible + Origin Rules）：packet-up 走 HTTP/1.1，stream-up 经 CF 以 h2c（明文 HTTP/2）回源，服务端双协议同端口，与原脚本架构一致。
不做 stream-one。

## 构建

依赖：g++ (C++17)、OpenSSL 开发库（`libssl-dev`）、nghttp2 开发库（`libnghttp2-dev`，h2c 回源）。ML-KEM-768 用 vendored
[mlkem-native](https://github.com/pq-code-package/mlkem-native)（`mlkem/`，许可证见 MLKEM-LICENSE）。

```sh
make
```

## 使用

```sh
./vxcpp genkey        # 生成 X25519 / ML-KEM-768 两组 decryption/encryption
./vxcpp --port 8080 --host example.com --path /随机路径 \
    --uuid <uuid> --decryption 'mlkem768x25519plus.native.600s....'
```

- `--decryption none` 可关加密（不推荐经 CDN 时使用，Payload 对 Cloudflare 可见）
- 支持 native / xorpub / random 三种模式、1-RTT 与 0-RTT ticket 复用
- 多个 `--uuid` 可加多个用户
- `--allow-private` 允许转发到内网地址（默认拦截，相当于脚本里的 geoip:private 规则）
- 客户端链接：stream-up `alpn=h2&mode=stream-up`，packet-up `alpn=h3&mode=packet-up`

Cloudflare 侧设置与原脚本一致：专用子域名、Flexible、Origin Rules
（主机名 + 路径前缀 → 源站端口）、橙云、该路径关缓存/跳过 WAF/开启 gRPC。

## 一键安装（Debian/Ubuntu + systemd）

```sh
curl -fsSL https://raw.githubusercontent.com/chaox7061/vxcpp/v1.14/scripts/vxcpp.sh -o vxcpp.sh
sh vxcpp.sh example.com [端口，默认 18083]
```

下载预编译静态二进制（amd64/arm64）到 /usr/local/bin/vxcpp，自动生成
UUID/随机路径/密钥，写配置 /etc/vxcpp.conf（600），systemd 或 OpenRC
服务（root 运行，Restart=always / supervise-daemon 自启），打印 stream-up + packet-up 两条链接。
重装会重新生成 UUID/路径/密钥。

## 运行保障

- 上下行分块队列 256KB 背压上限（多会话 RSS 主因），packet-up 重排缓冲 8MB / 1024 包上限，h2c 连接窗口 16MB、单流窗口 1MB
- 会话上限 4096，连接上限 8192，GET 未到 30 秒回收，未认证 60 秒回收，空闲 15 分钟回收
- stream-up 25 秒 padding 防中间层超时（HTTP/1.1 与 h2c），HTTP 头 60 秒 slow-loris 期限
- 0-RTT ticket 表上限 16384，过期定期清理；SSRF 拦截含 IPv4-mapped/NAT64/6to4
- packet-up 支持 HTTP keep-alive 复用连接
- 默认拦截内网目标，Host/路径/x_padding 校验

## 已验证

- 本地 Xray 客户端互通：none / X25519 / ML-KEM-768，native / xorpub / random，1-RTT 与 0-RTT
- aws01 真机 + 真实 Cloudflare CDN：packet-up + Encryption 实测约 7.9 MB/s（RN 客户端）
