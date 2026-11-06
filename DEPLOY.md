# Earthran 服务器管理助手

基于现有 3X-UI 安装器的个人品牌版本，提供管理员分配账号、独立登录会话、SSH 安装和节点工具。原项目 MIT 许可证保留在 LICENSE。

## Debian 部署

前提：已安装 Docker Engine 和 Compose 插件；一个独立子域名的 A/AAAA 记录指向服务器；公网 TCP 80、443 可达且未被其他服务占用。若服务器已有反向代理，请将本项目接入现有代理，不要直接占用同一端口。

上传当前目录中的源码（不要上传 node_modules、data、日志或旧压缩包），然后：

```bash
cp .env.example .env
nano .env
# 设置 DOMAIN=你的子域名，仅填域名，不含 https:// 和路径
# 同时设置 VAULT_KEY 为 openssl rand -hex 32 生成的值（详见文末）
# 在项目目录执行
 docker compose up -d --build
```

Caddy 负责 HTTPS 证书及续期，应用 3930 端口仅在容器网络内开放。

## 创建账号 / 重置密码

账号由运营者创建，不开放自助注册。用户名使用 3–64 位英文字母、数字、点、下划线或短横线；密码至少 12 位。以下命令在 Debian Bash 中执行，密码输入不显示且不进入命令行参数：

```bash
read -rsp '用户密码: ' EARTHRAN_PASSWORD; echo
printf '%s' "$EARTHRAN_PASSWORD" | docker compose exec -T app node scripts/users.js add alice
unset EARTHRAN_PASSWORD
```

对已有账号执行 add 会重置密码，并使原会话失效。账号列表和删除：

```bash
docker compose exec -T app node scripts/users.js list
docker compose exec -T app node scripts/users.js delete alice
```

访问 `https://你的子域名` 登录。退出会断开当前会话的连接；会话 8 小时后到期，应用重启后需重新登录。账号文件存储于 accounts 卷，仅保存随机盐和 scrypt 密码哈希。操作账号文件时请串行执行管理命令。

## 本地运行

```powershell
'替换成至少12位的独立密码' | node scripts/users.js add earthran
npm start
```

打开 http://127.0.0.1:3930。默认仅监听本机。服务器生产部署必须设置 PUBLIC_ORIGIN 为真实 HTTPS 域名。

## 数据与运行边界

SSH 密码和私钥通过 HTTPS 送到运营服务器，再由服务端连接目标 VPS。应用不把 SSH 凭据写入账号文件，但浏览器结果、终端输出或目标安装脚本仍可能包含敏感内容，请勿分享这些内容或记录响应体。账号之间不共享 Socket.IO 消息和安装连接；目前不保存服务器资产和操作历史，没有用户配额或计费功能。

此版本适合管理员邀请的有限用户群。所有登录用户都能通过后端发起 SSH 连接并执行远端命令，因此不要给不受信任的人发账号；已有公网目标校验、并发限制和基础审计，仍未实现面向陌生用户的完整执行隔离、任务队列和资源配额。应用运行于独立容器，勿挂载宿主机密钥或 Docker socket。需要完全开放注册时，应先补齐上述隔离措施。

登录尝试按代理连接地址限制为 15 分钟 20 次。默认 Caddy 后方所有用户共享此限制，避免信任伪造的客户端 IP；大规模部署需配置可信代理和独立的限流层。

备份 accounts 卷；不要使用 `docker compose down -v`，这会删除账号和证书卷。日志查看：`docker compose logs --tail=100 app`。

原项目版权和许可见 LICENSE；Earthran 为此修改版的展示品牌，与 3X-UI 官方无隶属关系。

## 我的服务器与凭据加密

支持按当前登录账号保存服务器名称、IP / 主机名、SSH 端口、用户名、域名和面板地址。密码为可选项，默认不保存；暂不保存 SSH 私钥。

服务器记录存储于 accounts 卷的 servers.json。密码使用 AES-256-GCM 加密。生产模式必须在 .env 中设置 VAULT_KEY（64位十六进制字符串）：

```bash
openssl rand -hex 32
# 将输出写入 .env 的 VAULT_KEY= 后面，并保护 .env 文件权限
chmod 600 .env
```

主密钥需独立、安全备份；丢失后无法解密已保存的凭据。不要随意更换已有密钥；当前版本尚无自动密钥轮换功能。备份账号/服务器卷时另行备份密钥。加密不能阻止本站运营者在连接时读取凭据。

本地开发未配置 VAULT_KEY 时，会在 data/vault.key 中生成本地主密钥，不能用于生产部署。启动前设置 PORT=3931 和 PUBLIC_ORIGIN=http://127.0.0.1:3931 可使用当前预览端口。

在「我的服务器」点击「使用」后可切换节点、安装、证书和修复工具；保存的密码不会下发浏览器，仅由服务端通过记录ID和当前账号解密。取消「记住 SSH 密码」并保存会清除该记录的凭据。删除记录不连接或卸载 VPS。
