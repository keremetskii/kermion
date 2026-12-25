# Track G: Vendor UNC Clustering & Anti-Conflation Scorecard

**Precision (Valid Merges):** `1.0000` · **Recall:** `1.0000` · **False-Merge Rate (Commodity/ORB Traps):** `0.0000` · **Exact Accuracy:** `1.0000` (609.1 ms)

| Pair ID | Category | Expected Merge | Predicted | Score | Anchors | Verdict |
| :--- | :--- | :---: | :---: | ---: | ---: | :---: |
| `G-POS-01` | Rare TLS Cert + JARM + Dedicated C2 IP | `True` | `True` | `0.55` | `3` | `PASS` |
| `G-POS-02` | Custom Appliance Backdoor (BRICKSTORM) + Unique SHA-256 | `True` | `True` | `0.55` | `2` | `PASS` |
| `G-POS-03` | Unique Telegram Exfil Bot + Affiliate Build ID | `True` | `True` | `0.55` | `2` | `PASS` |
| `G-POS-04` | Non-Leaked Cobalt Strike Watermark + Dedicated TeamServer | `True` | `True` | `0.88` | `2` | `PASS` |
| `G-POS-05` | Rare Favicon Hash + Shared AiTM Backend Origin | `True` | `True` | `0.67` | `2` | `PASS` |
| `G-POS-06` | Unique Remcos Assigned Name + RC4 Key + Dedicated Domain | `True` | `True` | `0.90` | `3` | `PASS` |
| `G-NEG-01` | Cracked Cobalt Strike Watermark (305419896) + Common TTP | `False` | `False` | `0.15` | `0` | `PASS` |
| `G-NEG-02` | Commodity LummaC2 Behind Shared Cloudflare CDN | `False` | `False` | `0.13` | `0` | `PASS` |
| `G-NEG-03` | Commodity AsyncRAT on Shared Commercial Hetzner VPS ASN | `False` | `False` | `0.08` | `0` | `PASS` |
| `G-NEG-04` | Shared SOHO ORB Relay + Same Public CISA KEV CVE | `False` | `False` | `0.08` | `0` | `PASS` |
| `G-NEG-05` | Two Independent RaaS Affiliates Using RansomHub + Rclone + AnyDesk | `False` | `False` | `0.08` | `0` | `PASS` |
| `G-NEG-06` | Commodity Sliver C2 + Ubiquitous ATT&CK TTPs Only | `False` | `False` | `0.12` | `0` | `PASS` |
