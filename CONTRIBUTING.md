# Contributing

Thanks for helping improve `mcp-vuln-lab`.

## Rules
- Python 3.12 stdlib only (no external runtime dependencies).
- Keep PoCs safe: temporary directories only, loopback only, no destructive behavior.
- Do not add secrets, tokens, API keys, or personal data.

## Development
```bash
python run_labs.py --all
python run_labs.py --all --strict-symlink
python -m unittest discover -s tests -v
```

## Pull Requests
Please include:
- What changed
- Why it changed
- Test output

