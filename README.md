# wxkit

本地微信 Mac 4.x 解密导出 CLI + MCP 服务（用户自备密钥）。

## 安全与合规边界

- **只接受用户自行提供的密钥**：本工具不包含、也不会执行任何内存读取、调试器附加（lldb）、关闭 SIP 或重签 WeChat.app 的操作。
- **不打印密钥**：错误消息、日志、诊断输出均不回显任何密钥内容。
- **发送保护**：CLI 默认预览（`--dry-run`），必须显式加 `--yes` 才会执行发送；MCP 工具 `wechat_send` 默认 `confirm=false` 仅返回预览。

## 密钥配置 (`keys.json`)

默认路径：`~/.config/wxkit/keys.json`（也可通过 `--keys <path>` 或环境变量 `WXKIT_KEYS` 指定）。

建议权限设为 `600`：

```bash
mkdir -p ~/.config/wxkit
chmod 700 ~/.config/wxkit
chmod 600 ~/.config/wxkit/keys.json
```

支持三种格式并可混用：

```json
{
  "keys": [
    "x'<64位hex密钥><32位hex salt>'",
    "<64位hex密钥>"
  ],
  "by_db": {
    "message/message_0.db": "<64位hex密钥>",
    "contact/contact.db": "<64位hex密钥>"
  }
}
```

匹配顺序：
1. `by_db` 中按相对路径（如 `message/message_0.db`）精确匹配；
2. `keys` 中带 salt 的条目（`x'<64hex><32hex>'` 或 96 位 hex）按数据库前 16 字节 salt 匹配；
3. `keys` 中 64 位纯密钥逐个通过第 1 页 HMAC-SHA512 校验。

## macOS 权限要求

- **读取微信数据**：终端或运行 MCP 的宿主应用可能需要「完全磁盘访问权限」（Full Disk Access），视系统策略而定。
- **发送消息 (`wx send` / `wechat_send`)**：依赖 AppleScript (`System Events`) 模拟键盘操作，需要为执行命令的宿主应用（Terminal / iTerm2 / Antigravity 等）开启：
  `系统设置 → 隐私与安全性 → 辅助功能 (Accessibility)`。

## CLI 用法

```bash
cd wxkit

# 诊断账号、数据库、keys.json 状态与解密结果
uv run wx doctor

# 解密所有数据库为普通 SQLite（包含 WAL 合并）
uv run wx decrypt --out /tmp/wx_decrypted

# 联系人 / 会话 / 消息 / 搜索 / 导出（JSONL 输出到 stdout）
uv run wx contacts [--query 关键词]
uv run wx sessions [--limit 50]
uv run wx messages --chat "备注或昵称或wxid" [--since 2026-12-01T00:00:00+08:00 | --last 50]
uv run wx search "关键词" [--chat "会话名"] [--limit 100]
uv run wx export [--chat "会话名"] [--since 2026-01-01] --out messages.jsonl
uv run wx watch [--interval 2]

# 发送（默认仅预览，不发送）
uv run wx send --to "文件传输助手" --text "测试" --dry-run
# 确认真实发送需显式传 --yes
uv run wx send --to "文件传输助手" --text "测试" --yes
```

## MCP 配置

提供 stdio MCP 服务入口 `wxkit-mcp`（可配置到支持 MCP 的本地客户端，如 Antigravity / Claude Desktop 等）：

```json
{
  "mcpServers": {
    "wechat": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/wxkit", "wxkit-mcp"]
    }
  }
}
```

提供 7 个工具：
- `wechat_doctor`
- `wechat_sessions`
- `wechat_contacts`
- `wechat_messages`
- `wechat_search`
- `wechat_new_messages`
- `wechat_send`

保存配置并重启对应 MCP 客户端后生效。
