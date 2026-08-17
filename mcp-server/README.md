# AI SOC Assistant — MCP Server

Ana projenin çekirdeğini (SplunkAdapter + SPL Guard + summarizer + hunting
playbooks) **Model Context Protocol** üzerinden Claude Desktop'a (ve diğer
MCP istemcilerine) sunan sarmalayıcı. Web arayüzünü kurmadan Splunk tool'larını
LLM'e bağlamak isteyenler için.

## Neyi expose ediyor

| Tool | Açıklama |
|---|---|
| `run_splunk_query(query)` | SPL sorgusu (regex + AST + fail-closed guard'dan geçer) |
| `get_siem_schema()` | Index, sourcetype, host, alan envanteri |
| `list_hunting_playbooks()` | 7 hazır hunting playbook kataloğu |
| `run_hunt_scan(playbook_ids?)` | Otomatik tarama — bulguları yapısal JSON döner |

## Güvenlik

MCP senaryosunda LLM istemci tarafındadır (Claude Desktop), yani bizim orchestrator
+ prompt injection savunması devre dışıdır. AMA:

- **SPL Guard aynen çalışır** — her sorgu regex + AST + fail-closed'dan geçer
- **Splunk servis hesabı salt-okunur (RBAC)** — guard bypass'lansa bile
  `delete`/`rest`/`collect` capability'leri hesap seviyesinde YOK
- **Maskeleme** — sonuçlar Claude'a gitmeden kişisel veri + iç ağ IP'leri maskelenir

## Kurulum

```bash
cd mcp-server
pip install -e .
```

Sonra Claude Desktop config'ine (`~/.config/claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "soc-assistant": {
      "command": "python",
      "args": ["-m", "server"],
      "cwd": "/path/to/soc_asistant/mcp-server",
      "env": {
        "SPLUNK_BASE_URL": "https://splunk:8089",
        "SPLUNK_TOKEN": "eyJ...",
        "SPLUNK_VERIFY_SSL": "false",
        "MASKING_MODE": "internal_only",
        "PYTHONPATH": "/path/to/soc_asistant/backend"
      }
    }
  }
}
```

Claude Desktop restart edildiğinde 4 tool otomatik keşfedilir. Doğal dilde sor:

> *"Son 1 saatte DC01'e brute force denemesi var mı?"*

Claude, `run_splunk_query` çağırır → guard denetler → Splunk'a gider → sonuç
maskelenip döner → Claude analiz yazar.
