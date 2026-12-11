# QUIC Initial 嗅探向量

- `v1.hex` / `v2.hex`：RFC 9001 / RFC 9369 附录 A.2 的完整 1200 字节 client Initial。预期 `example.com`。
- `split.hex`：使用 RFC 9001 A.1 的 client key/IV/HP，由独立的 Go `crypto/aes` 和 `cipher.NewGCM` 加密 A.2 的 ClientHello。UDP 内前 600 字节为 PN 258（2 字节编号，含 ACK 与偏移 95 起的 CRYPTO），后 600 字节为 PN 259（1 字节编号，含偏移 0–99 的 CRYPTO）。偏移 95–99 重叠且相同，预期 `example.com`。
- `overlap.hex`：同 `split.hex`，但第二个 CRYPTO 的偏移 98 与第一片冲突，须拒绝。
- `overflow.hex`：在完整 ClientHello 后加入偏移 20000 的 CRYPTO 片段并正确认证，超过重组上限，须拒绝。

测试与 fuzz 仅读取文件，不运行生成器、不访问网络。
