# Assumptions and Limitations

## General

- Python 3.10 or later is supported.
- The supplied input formats are representative of the formats assessed here;
  the parsers are intentionally readable rather than attempting to cover every
  vendor syntax or syslog variation.
- SQLite is used so a reviewer does not need to install or configure a database
  server.
- Generated timestamps use the local system clock unless the input already
  includes a timestamp.

## Task-specific assumptions

- Task 1 accepts both `.log` and `.txt` files because the provided samples use
  `.txt` even though the assessment describes `.log` files.
- Task 2 treats an identical subnet on exactly two interfaces as an intentional
  transit link only when both descriptions contain `Link to`.
- Task 2 uses the most common declared OSPF area and BGP ASN as the expected
  internal topology values. A different value is reported for review rather
  than silently treated as invalid configuration.
- Task 3 uses deterministic mock mode when no Gemini API key is configured.
- Task 4 expects two separately prepared Linux VMs and an Ansible-capable Linux
  or WSL control node.

## Sample output snapshot

- Task 1 sample input: 109 parsed events and 35 risk findings.
- Task 1 risk distribution: Low 10, Medium 17, High 6, Critical 2.
- Task 2 supplied audit: 7 devices, 109 linked log events, and 32 validation rows.
- Task 3 evidence uses deterministic mock mode and does not require a paid API call.
