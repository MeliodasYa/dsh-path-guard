# dsh-path-guard

Zero-token path traversal & Zip Slip auditor for JS/TS and Python: flags user input in path.join/resolve, sendFile, fs and open() sinks, tarfile.extractall() without filter, archive entry names written unchecked, startsWith(root) prefix bypasses, and naive '../' stripping, plus a safeJoin/safe_join generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `path_guard_scan`: Scan JS/TS and Python files for path traversal and Zip Slip: request input in path/fs/open/sendFile sinks, tarfile.extractall() without filter, unchecked archive entry paths, startsWith(root) prefix bypasses, and naive '../' stripping.
- `path_guard_generate_safe_join`: Generate safeJoin (Node.js) and safe_join + safe tar extraction (Python) helpers bound to a root directory name.

## Develop

```bash
npm run check
```

## License

MIT
