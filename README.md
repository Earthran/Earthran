# Earthran · 服务器管理工作台

Earthran 是一个可自行部署的 3X-UI 安装与维护工作台。提供账号登录、服务器资料管理、SSH 安装、节点创建、域名证书与修复工具。

## 功能

- 左侧导航与分步安装，管理员创建账号，各账号独立保存服务器资料。
- 可选加密保存 SSH 密码，服务端使用 AES-256-GCM；生产环境需自行配置 VAULT_KEY。
- 10 种节点方案：VLESS TCP Reality、XHTTP Reality、TCP TLS、WS TLS、gRPC TLS；VMess TCP、WS TLS；Trojan TLS；Shadowsocks AES-128-GCM（仅 TCP）；SOCKS5（仅 TCP）。
- 随机分配节点端口、端口冲突停止、自动生成客户端链接和二维码。
- Reality 候选从目标 VPS 测量；自动优选和手动指定分开。
- 节点数据库修改前备份与失败恢复机制；任务并发限制、操作超时及审计记录。

## 部署与使用

详见 [Debian / Docker / HTTPS 部署指南](DEPLOY.md)。低内存个人部署使用 compose.small.yaml；已有反向代理可参考 compose.nginx.yaml。

本地开发需要 Node.js 24：

```bash
npm ci
npm test
```

首次运行须通过 scripts/users.js 创建账号，密码从标准输入读取；具体命令见部署指南。随后执行 npm start，默认地址为 http://127.0.0.1:3930。

## 使用边界

SSH 凭据会经过运行本项目的服务器。仅向可信运营者提供凭据；不要把 .env、data、备份、节点链接或二维码提交到公开仓库。当前账号由管理员分配，无自助注册。命令工具能在用户提供的 SSH 权限下执行命令，部署前需评估运营及资源限制。

扫描结果只验证 TLS 条件与耗时，不代表完整客户端兼容性。不同 3X-UI 版本的数据库结构、证书和协议需在测试 VPS 上验证；数据库备份与自动恢复仍应配合独立备份。未对所有版本、平台和全部协议完成端到端验证。

## 许可与致谢

采用 [MIT License](LICENSE)，保留原作者“村长实验室”的版权声明。本项目基于原 3X-UI 可视化安装器修改；面板上游为 [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui)。Earthran 是定制工作台，并非上游官方项目。
