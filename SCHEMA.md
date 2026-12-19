# WeChat Mac 4.2.0 实测数据库表结构（SCHEMA）

> 状态：**已实测验证**（2026-12-16，基于本机 WeChat Mac 4.2.0 解密后的 SQLite 数据库元数据）。

## 1. `contact/contact.db`（17 张表）

核心表：`contact`（另有 `chat_room`、`chat_room_info_detail`、`chatroom_member`、`biz_info`、`contact_label`、`name2id`、`stranger` 等）

`contact` 列：
- `id` (`INTEGER`)
- `username` (`TEXT`) — 群聊以 `@chatroom` 结尾
- `local_type` (`INTEGER`)
- `alias` (`TEXT`)
- `encrypt_username` (`TEXT`)
- `flag` (`INTEGER`), `delete_flag` (`INTEGER`), `verify_flag` (`INTEGER`)
- `remark` (`TEXT`), `remark_quan_pin` (`TEXT`), `remark_pin_yin_initial` (`TEXT`)
- `nick_name` (`TEXT`), `pin_yin_initial` (`TEXT`), `quan_pin` (`TEXT`)
- `big_head_url` (`TEXT`), `small_head_url` (`TEXT`), `head_img_md5` (`TEXT`)
- `chat_room_notify` (`INTEGER`), `is_in_chat_room` (`INTEGER`), `chat_room_type` (`INTEGER`)
- `description` (`TEXT`), `extra_buffer` (`BLOB`)

显示名优先级：`remark` → `nick_name` → `username`。

## 2. `session/session.db`（8 张表）

核心表：`SessionTable`（另有 `Name2Id`、`SessionDraft`、`SessionDeleteTable`、`SessionRedTipsTable` 等）

`SessionTable` 列：
- `username` (`TEXT`)
- `type` (`INTEGER`)
- `unread_count` (`INTEGER`)
- `unread_first_msg_srv_id` (`INTEGER`)
- `unread_first_pat_msg_local_id` (`INTEGER`)
- `unread_first_pat_msg_sort_seq` (`INTEGER`)
- `is_hidden` (`INTEGER`)
- `summary` (`TEXT`)
- `draft` (`TEXT`)
- `status` (`INTEGER`)
- `last_timestamp` (`INTEGER`)
- `sort_timestamp` (`INTEGER`)
- `last_clear_unread_timestamp` (`INTEGER`)
- `last_msg_locald_id` (`INTEGER`)
- `last_msg_type` (`INTEGER`)
- `last_msg_sub_type` (`INTEGER`)
- `last_msg_sender` (`TEXT`)
- `last_sender_display_name` (`TEXT`)
- `last_msg_ext_type` (`INTEGER`)

## 3. `message/message_<N>.db`（分片 `message_0.db` ~ `message_4.db`）

辅助表：
- `Name2Id`：`rowid` 映射到 `user_name` (`TEXT`)、`is_session` (`INTEGER`)
- `wcdb_builtin_compression_record`、`DeleteInfo`、`DeleteResInfo`、`HistoryAddMsgInfo`、`HistorySysMsgInfo`、`SendInfo`、`TimeStamp`

会话消息表：`Msg_<md5(username)>`（`message_0.db` 中实测 652 张）

`Msg_<md5>` 列：
- `local_id` (`INTEGER`)
- `server_id` (`INTEGER`)
- `local_type` (`INTEGER`) — 取低 32 位 `local_type & 0xFFFFFFFF`
- `sort_seq` (`INTEGER`)
- `real_sender_id` (`INTEGER`) — 指向 `Name2Id.rowid`
- `create_time` (`INTEGER`)
- `status` (`INTEGER`), `upload_status` (`INTEGER`), `download_status` (`INTEGER`)
- `server_seq` (`INTEGER`), `origin_source` (`INTEGER`)
- `source` (`TEXT`)
- `message_content` (`TEXT` / `BLOB`：zstd 压缩时以 `28 B5 2F FD` 开头，配合 `WCDB_CT_message_content` 标记)
- `compress_content` (`TEXT`)
- `packed_info_data` (`BLOB`)
- `WCDB_CT_message_content` (`INTEGER`), `WCDB_CT_source` (`INTEGER`)

## 4. 只读打开注意
- 解密后的数据库保留了原始 WAL 模式头（header bytes 18–19 = `2, 2`），以静态只读方式打开时需使用 URI 参数 `mode=ro&immutable=1`，避免 SQLite 尝试创建 `-shm` 文件导致只读目录报错。
