# llm-guardrail-proxy

<p align="left">
  <a href="https://github.com/AmirMA-git/llm-guardrail-proxy/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/llm-guardrail-proxy/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Category-AI_Governance_%26_DLP-2FA37C?style=flat-square" alt="AI Governance" />
  <img src="https://img.shields.io/badge/Dependencies-Stdlib_Only-4E8CC9?style=flat-square" alt="Stdlib Only" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

Stdlib-only outbound DLP gateway and Python SDK that redacts PII, internal IPs, API keys, and Luhn-valid payment cards, and blocks PEM private keys before prompts leave your network to external LLM APIs.

---

## Background

When engineering teams adopt external LLM APIs, sensitive strings inevitably end up pasted into prompts: customer emails, RFC-1918 host addresses, cloud access keys, JWTs, or PEM private key blocks.

`llm-guardrail-proxy` runs either as a direct Python import (`guardrail.redactor.sanitize_prompt`) or as a local HTTP endpoint (`POST /v1/sanitize`). It scrubs sensitive tokens inline, validates candidate card numbers with a Luhn check so order IDs and timestamps are left untouched, hard-blocks private key material (`HTTP 422` / exit code `2`), and returns redaction counts without logging raw secrets.

## CLI Redaction Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="LLM Guardrail Proxy CLI Output" width="100%" />
</p>

## Policy Rules

| Rule Category | Action | Scope |
| :--- | :--- | :--- |
| Credentials | Redact inline | OpenAI API keys (`sk-...`), AWS access keys (`AKIA...`), GitHub tokens (`ghp_/gho_...`), JWTs |
| PII & Internal IPs | Redact inline | Email addresses, Luhn-validated payment card numbers, private RFC-1918 IPv4 addresses |
| Hard Blocks | HTTP `422` / Exit `2` | PEM private key headers (`RSA`/`EC`/`OPENSSH`) and prompts exceeding `max_chars` |
| Audit Output | JSON counts | Per-category redaction summary with no raw secret echo |

## Quick Start

```bash
git clone https://github.com/AmirMA-git/llm-guardrail-proxy.git
cd llm-guardrail-proxy

# Run unit tests
python3 -m unittest discover -s tests -v

# Start local HTTP sanitization gateway on 127.0.0.1:8090
python3 guardrail_cli.py serve --port 8090
```

Example request:

```bash
curl -s -X POST http://127.0.0.1:8090/v1/sanitize \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Debug host 10.10.4.22 for ops@company.com with token ghp_1234567890abcdefghij"}'
```

## License

MIT License. See [LICENSE](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
