# depshield

Zero-dependency local **`package.json` & npm Supply-Chain Security Auditor** — catches `*`/`latest` unpinned ranges, non-registry tarball URLs, suspicious `preinstall`/`postinstall` curl/bash scripts, typosquatting lookalikes, and missing `engines` with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/depshield --demo
npx @farryq/depshield . --sarif --output depshield.sarif
```

## License
MIT
