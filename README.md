# vxcpp

C++ 原生 VLESS + XHTTP + VLESS Encryption 服务端核心，不依赖 Xray。
只保留适合 Cloudflare CDN 的模式：**stream-up**（h2 主链接）+ **packet-up**（h3 备用），
源站明文 HTTP/1.1 回源（Flexible + Origin Rules），与原脚本架构一致。
不做 stream-one（直连模式，CDN 下用不上）。

## 构建

依赖：g++ (C++17)、OpenSSL 开发库（`libssl-dev`）。ML-KEM-768 用 vendored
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
- 客户端链接与原脚本相同：`alpn=h2&mode=stream-up` 主链接，`alpn=h3&mode=packet-up` 备用

Cloudflare 侧设置与原脚本一致：专用子域名、Flexible、Origin Rules
（主机名 + 路径前缀 → 源站端口）、橙云、该路径关缓存/跳过 WAF/开启 gRPC。

## 一键安装（Debian/Ubuntu + systemd）

```sh
sh install.sh install example.com 8080
sh install.sh info|status|uninstall [-y]
```

自动生成 UUID/随机路径/ML-KEM-768 密钥，写配置（640，专用用户 vlessxhttp 运行）、
systemd unit（Restart=always + 沙箱加固）、防火墙基本放行，打印 h2/h3 两条链接。
重装复用已有 UUID/路径/密钥，`ROTATE=1` 重新生成。

## 运行保障

- 上下行队列 8MB 背压上限，packet-up 重排缓冲 32MB 上限（防 #7764 类 OOM）
- 会话上限 4096，GET 未到 30 秒回收，空闲 15 分钟回收
- stream-up 响应每 25 秒发 padding chunk（同 Xray scStreamUpServerSecs，防中间层超时）
- packet-up 支持 HTTP keep-alive 复用连接
- 默认拦截内网目标，Host/路径/x_padding 校验

## 已验证（本地，Xray v26.12.22 客户端互通）

- none / X25519 / ML-KEM-768 三种认证 × stream-up，ML-KEM × packet-up
- native / xorpub / random 三种模式，1-RTT 与 0-RTT
- 5MB 下载 cmp 一致，5MB 上传+下载 echo 一致，30 并发 echo 全通
- install.sh mock systemd 全流程（install/info/uninstall）

未在真实 Cloudflare 边缘和真实服务器上跑过，上线后建议先观察 journal 日志。
