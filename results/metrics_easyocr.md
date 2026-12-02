# ScreenGuard evaluation (10 screenshots, OCR: easyocr)

| Detectors | Precision | Recall | F1 | Fully redacted | FP rate (lines) |
|---|---|---|---|---|---|
| regex | 0.95 | 0.63 | 0.76 | 0.53 | 0.000 |
| regex+ner | 0.84 | 0.90 | 0.87 | 0.80 | 0.033 |
| regex+ner+classifier | 0.81 | 0.97 | 0.88 | 0.87 | 0.054 |

| Stage | Mean s/image | Median |
|---|---|---|
| ocr | 9.144 | 9.147 |
| regex | 0.000 | 0.000 |
| ner | 0.008 | 0.008 |
| classifier | 0.002 | 0.002 |
| merge | 0.004 | 0.004 |
| total | 9.158 | 9.162 |

| Category | Detected |
|---|---|
| address | 2/2 |
| api_key | 1/2 |
| aws_access_key | 1/1 |
| aws_secret_key | 1/1 |
| connection_string | 1/1 |
| credit_card | 1/1 |
| date_of_birth | 1/1 |
| email | 4/4 |
| github_token | 1/1 |
| ip_address | 3/3 |
| jwt | 1/1 |
| name | 6/6 |
| password | 2/2 |
| phone | 2/2 |
| slack_token | 1/1 |
| ssn | 1/1 |

Safe screenshots with any finding: 0/3

| Image | Type | Detected | Fully redacted | Missed | False positives |
|---|---|---|---|---|---|
| sahas_01.png | terminal | 4/4 | 4/4 | - | 10.0.4.17 |
| sahas_02.png | env_file | 3/3 | 2/3 | - | ScreenGuard |
| sahas_03.png | chat | 5/5 | 5/5 | - | - |
| sahas_04.png | email | 6/6 | 5/6 | - | Inbox; Mail |
| sahas_05.png | form | 6/6 | 6/6 | - | - |
| sahas_06.png | code | 1/2 | 1/2 | AIzafXfK... | GITHUB  TOKEN; Client; token-GITHUB_TOKEN_ |
| sahas_07.png | logs | 4/4 | 3/4 | - | - |
| sahas_08.png | terminal_safe | 0/0 | 0/0 | - | - |
| sahas_09.png | doc_safe | 0/0 | 0/0 | - | - |
| sahas_10.png | code_safe | 0/0 | 0/0 | - | - |
