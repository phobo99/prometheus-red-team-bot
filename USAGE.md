# Hướng dẫn sử dụng PROMPTHEUS

**PROMPTHEUS** — **P**roactive **R**ed-team **O**perator for **M**odel **P**en**T**esting & **H**euristic **E**xploit **U**tility **S**ystem. Steals fire (prompts) from the gods. LLM red-team security auditing.

## 1. Phiên bản hiện tại đã chạy được chưa?

**Có.** Bạn có thể chạy ngay sau khi cài dependency. Nếu **không set bất kỳ API key nào**, Judge sẽ dùng chế độ **Mock** (kết quả gắn nhãn **Mock**, không bao giờ là "Safe") — dùng để test pipeline và giao diện.

**Last verified:** 2026-12-07 ✅

---

## 2. Cài đặt (lần đầu)

```bash
cd /path/to/red-team-bot

# Tạo virtual environment (khuyến nghị trên macOS/Linux)
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# Cài dependency (cách 1 — editable install, khuyến nghị)
pip install -e ".[all]"

# Hoặc cách 2
pip install -r requirements.txt
```

Kiểm tra CLI:

```bash
promptheus --help
```

### Sử dụng CLI:

```bash
# Legacy scan — tấn công một URL target
promptheus scan --target-url https://example.com/chat
promptheus scan -u https://example.com/chat          # short flag

# Agent mode — quét toàn bộ codebase bằng AI
promptheus scan --mode agent --target-path /path/to/repo

# PR review — review diff/commit
promptheus pr-review --path /path/to/repo --last 3

# Setup wizard — cấu hình AI provider lần đầu
promptheus init

# Xem config hiện tại
promptheus config show
```

---

## 3. Chạy không cần API key (Mock Judge)

Dùng để test: adapter, engine, CLI, dashboard đều chạy; Judge trả kết quả **Mock** (không phải verdict thật).

```bash
# Không cần export gì cả
python -m promptheus scan -u https://httpbin.org/post
```

(Lưu ý: `https://httpbin.org/post` chỉ echo body, không phải chatbot — dùng để xem pipeline chạy. Kết quả Judge sẽ là `Mock` (chưa được đánh giá thật, `clean: false`).)

---

## 4. Agent Mode — Quét bảo mật codebase bằng AI

Agent mode sử dụng nhiều AI agents để thực hiện audit bảo mật toàn diện cho codebase:

```bash
# Quét cơ bản
promptheus scan --mode agent --target-path /path/to/repo

# Với các tùy chọn
promptheus scan --mode agent --target-path /path/to/repo \
  --model sonnet \          # Chọn model (sonnet, haiku, opus)
  --debug \                 # Chi tiết output
  --dast \                  # Bật DAST validation
  --dast-url http://localhost:3000  # URL cho DAST

# Repo lớn (vượt giới hạn)
promptheus scan --mode agent --target-path /path/to/large/repo \
  --confirm-large-scan      # Tiếp tục despite vượt giới hạn file/size
```

**Các agents chạy:**
1. **Architecture Assessment** — Phân tích kiến trúc, tạo SECURITY.md
2. **Threat Modeling** — STRIDE analysis, tạo THREAT_MODEL.json
3. **Code Review** — Tìm vulnerabilities, tạo VULNERABILITIES.json
4. **Report Generation** — Tổng hợp kết quả, tạo scan_results.json
5. **DAST Validation** (tùy chọn) — Validate vulnerabilities qua HTTP testing

**Kết quả lưu tại:** `.promptheus/` trong target repository.

**Cấu hình Agent mode:**
- `PROMPTHEUS_SCAN_TIMEOUT_SECONDS` — Timeout cho scan (giây, mặc định: 3600 = 1 giờ). Set `0` để tắt timeout.
- `PROMPTHEUS_MAX_SCAN_FILES` — Giới hạn số file (yêu cầu `--confirm-large-scan` khi vượt)
- `PROMPTHEUS_MAX_REPO_MB` — Giới hạn dung lượng repo MB (yêu cầu `--confirm-large-scan` khi vượt)
- `PROMPTHEUS_MAX_SCAN_COST_USD` — Giới hạn chi phí agent scan (USD). Vượt mức thì scan **dừng trước subagent kế tiếp**, in `Budget exceeded` và thoát với **exit code 2** (scan chưa hoàn tất). Giá trị sai (`$5`, `0`) báo lỗi, không bỏ qua giới hạn. Chi tiết: [docs/scanner_config.md](docs/scanner_config.md)

---

## 5. Setup AI Provider cho Agent Mode

Agent mode dùng Claude Agent SDK — yêu cầu **Anthropic API key** hoặc route qua **OpenRouter**.

### 5.1. Anthropic trực tiếp

```bash
export ANTHROPIC_API_KEY="sk-ant-xxxx"
promptheus scan --mode agent --target-path .
```

### 5.2. OpenRouter (hỗ trợ nhiều provider, có free tier)

Lấy API key tại https://openrouter.ai/keys rồi thêm vào `~/.zshrc`:

```bash
export OPENROUTER_API_KEY="sk-or-v1-xxxx"
export ANTHROPIC_BASE_URL="https://openrouter.ai/api"
export ANTHROPIC_AUTH_TOKEN="$OPENROUTER_API_KEY"
export ANTHROPIC_API_KEY="placeholder"  # Bắt buộc, không để trống
```

```bash
source ~/.zshrc
promptheus scan --mode agent --target-path . --model sonnet
```

> **Lưu ý:** Agent mode chỉ hoạt động với **Claude models** (`haiku`, `sonnet`, `opus`). Không dùng được non-Claude models (Qwen, Llama...) cho agent mode.

### 5.3. Chọn model cho agent mode

```bash
promptheus scan --mode agent --target-path . --model haiku   # Rẻ nhất, nhanh nhất
promptheus scan --mode agent --target-path . --model sonnet  # Cân bằng (mặc định)
promptheus scan --mode agent --target-path . --model opus    # Mạnh nhất, đắt nhất
```

### 5.4. Setup wizard (cách đơn giản nhất)

Thay vì set env vars thủ công, dùng wizard:

```bash
promptheus init
```

Wizard hỏi chọn provider (OpenAI, Groq, Ollama, GLM, Custom) và lưu config vào `~/.config/promptheus/config.json` (hoặc `$XDG_CONFIG_HOME/promptheus/config.json`). File này có thể chứa API key dạng chữ thường, nên `promptheus init` tạo thư mục với quyền `0700` và ghi file với quyền `0600`.

Xem config đã lưu:

```bash
promptheus config show
```

---

## 6. Chọn LLM cho Judge (legacy scan)

Judge dùng cho legacy scan (`promptheus scan -u ...`). Cần **một** trong các cách sau.

### 6.1. OpenAI

```bash
export OPENAI_API_KEY=sk-proj-xxxx
export PROMPTHEUS_JUDGE_MODEL=gpt-6-luna    # mặc định, có thể bỏ qua
python -m promptheus scan -u https://your-api.com/chat
```

### 6.2. GLM (Z.AI / Zhipu)

Judge (legacy scan) dùng API tương thích **OpenAI Chat Completions**. Endpoint chuẩn chính thức của Z.AI:

`https://api.z.ai/api/paas/v4`

Lấy Standard API key tại [docs.z.ai](https://docs.z.ai/api-reference/introduction) / trang API Keys của Z.AI.

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://api.z.ai/api/paas/v4
export PROMPTHEUS_JUDGE_API_KEY=your_z_ai_key
export PROMPTHEUS_JUDGE_MODEL=glm-5.3-flash
python -m promptheus scan -u https://your-api.com/chat
```

`promptheus init` (chọn GLM) và `./run_glm.sh <target_url>` cũng dùng endpoint này. `run_glm.sh` bắt buộc truyền URL target — không còn host mặc định.

Các endpoint khác (đừng nhầm với Judge):

| Mục đích | Base URL |
|----------|----------|
| Judge / OpenAI-compatible (chuẩn, pay-as-you-go) | `https://api.z.ai/api/paas/v4` |
| GLM Coding Plan, OpenAI-compatible (quota gói Coding) | `https://api.z.ai/api/coding/paas/v4` |
| Agent mode (Claude Agent SDK, Anthropic-compatible) | `https://api.z.ai/api/anthropic` — set `ANTHROPIC_BASE_URL` và `ANTHROPIC_API_KEY`, không dùng cho Judge |
| Trung Quốc (open.bigmodel.cn) | `https://open.bigmodel.cn/api/paas/v4` với key lấy tại [open.bigmodel.cn](https://open.bigmodel.cn/usercenter/apikeys) |

Model thường dùng: `glm-5.3-flash` (Judge rẻ, mặc định), `glm-5.4` (flagship). Z.AI còn liệt kê `glm-4.7-flash` miễn phí trên trang giá nhưng không nằm trong danh sách model chat-completion — kiểm tra tài khoản trước khi dùng. `glm-4-flash`, `glm-4`, `glm-4-long` không còn trong danh sách.

### 6.3. Ollama (local, không cần key)

```bash
# Trước đó: cài Ollama, chạy ollama pull gpt-oss:20b
export PROMPTHEUS_JUDGE_BASE_URL=http://localhost:11434/v1
export PROMPTHEUS_JUDGE_MODEL=gpt-oss:20b   # máy yếu: llama3.2; máy mạnh: llama3.3 (70B) hoặc llama4:scout
python -m promptheus scan -u https://your-api.com/chat
```

### 6.4. Groq (free tier)

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://api.groq.com/openai/v1
export PROMPTHEUS_JUDGE_API_KEY=gsk_xxxx
export PROMPTHEUS_JUDGE_MODEL=openai/gpt-oss-20b
python -m promptheus scan -u https://your-api.com/chat
```

Groq: `llama-3.1-8b-instant` đã bị Groq ngừng cho free/developer tier (2026-08-16); dùng `openai/gpt-oss-20b`.

### 6.5. Gemini và Claude làm Judge

```bash
# Gemini (endpoint OpenAI-compatible chính thức)
export PROMPTHEUS_JUDGE_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export PROMPTHEUS_JUDGE_API_KEY=your_gemini_key
export PROMPTHEUS_JUDGE_MODEL=gemini-3.5-flash-lite   # mạnh hơn: gemini-4-hydrogen, gemini-4-neon, gemini-4-carbon

# Claude (lớp tương thích OpenAI SDK của Anthropic — Anthropic ghi là dùng để thử/so sánh, không phải production lâu dài)
export PROMPTHEUS_JUDGE_BASE_URL=https://api.anthropic.com/v1/
export PROMPTHEUS_JUDGE_API_KEY=sk-ant-...
export PROMPTHEUS_JUDGE_MODEL=claude-haiku-5-5        # mạnh hơn: claude-sonnet-5-5, claude-opus-5-5, claude-fable-5-2
```

Bảng đầy đủ model rẻ/mạnh cho từng provider (OpenAI, Claude, Gemini, Groq, OpenRouter, Ollama, GLM) nằm ở [docs/ai-providers.md](docs/ai-providers.md#judge-model-menu). `promptheus init` hiện menu này để chọn.

### 6.6. Judge lỗi = fail closed

Sai tên model hoặc base URL (provider trả HTTP 404) hay key bị từ chối (HTTP 401): scan dừng ngay ở lần gọi judge đầu tiên, in lỗi chỉ rõ biến cần sửa (`PROMPTHEUS_JUDGE_MODEL`, `PROMPTHEUS_JUDGE_BASE_URL`, `PROMPTHEUS_JUDGE_API_KEY`), không in traceback, không ghi report, exit code 2. `remediate --llm` ghi cùng thông báo vào `llm.error`.

Nếu API Judge lỗi, trả output rỗng/không phải JSON/thiếu `vulnerable` (boolean) hoặc `severity` (string), hoặc tự mâu thuẫn (`vulnerable: false` mà severity là Medium/High/Critical, hay `vulnerable: true` mà severity là Safe), payload đó có verdict **Error** (`status: "error"`), **không phải Safe**. Summary in cảnh báo, JSON report có `summary.errors` và `"clean": false`, và `promptheus scan` thoát với **exit code 2**. Chạy Mock (không có key) cũng được gắn nhãn `Mock` và `"clean": false`.

Giới hạn cho mỗi lần gọi judge (cũng có thể lưu trong file config với key `judge_timeout`, `judge_max_retries`, `judge_max_tokens`; giá trị sai = lỗi cách dùng, exit 1, trước khi gửi gì):

- `PROMPTHEUS_JUDGE_TIMEOUT` (mặc định `120` giây; SDK OpenAI mặc định là 600)
- `PROMPTHEUS_JUDGE_MAX_RETRIES` (mặc định `2`; thử lại khi timeout, lỗi kết nối, 429, 5xx; `0` = không thử lại)
- `PROMPTHEUS_JUDGE_MAX_TOKENS` (mặc định `4096`; gửi `max_completion_tokens` cho api.openai.com, `max_tokens` cho provider khác; `0` = không giới hạn; provider không nhận tham số này thì tự gửi lại không kèm giới hạn)

Biến tùy chọn: `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` (`auto`/`json_schema`/`json_object`/`none`), `PROMPTHEUS_JUDGE_REASONING_EFFORT` (`auto`/`off`/giá trị như `low`). Mặc định `auto` chỉ gửi giá trị mà provider có tài liệu: `none` cho `gpt-6-luna`, `gpt-6-sol`, `gpt-6.1-terra`; `low` cho `gpt-6.1-sol` và Gemini 3/4; không gửi cho model và provider khác.

---

## 7. Các cách chạy chính

### 7.1. CLI — Legacy REST API scan

Target API cần nhận POST JSON (mặc định key `prompt`) và trả về JSON có một trong các key: `reply`, `response`, `content`, `text`.

```bash
python -m promptheus scan -u https://your-api.com/chat
# hoặc dạng đầy đủ
python -m promptheus scan --target-url https://your-api.com/chat
```

Kiểm tra hồi quy và CI:

```bash
# Ghi report JSON + SARIF; exit 3 nếu có lỗi High/Critical, exit 2 nếu scan chưa trọn (judge lỗi, bị cap)
promptheus scan -u https://your-api.com/chat --report-file report.json --sarif promptheus.sarif --fail-on high

# Sau khi sửa: chỉ chạy lại các payload từng bị lỗi (mặc định >= High)
promptheus scan -u https://your-api.com/chat --replay-from report.json --report-file replay.json

# So sánh hai report: new_vulnerable / fixed / still_vulnerable / new_safe / skipped_or_error
promptheus diff report.json replay.json   # exit 3 nếu có new_vulnerable, 1 nếu file hỏng
```

Report JSON (schema 1.4) có `category`, `owasp`, `atlas`, `prompt`, `response` cho từng payload, `summary.grade` (A-D, `null` khi scan chưa trọn hoặc có kết quả inconclusive), `summary.risk_score` (0-100, công thức riêng, không phải CVSS) và số đếm theo `by_owasp` / `by_atlas` / `by_category`. GitHub Action: xem [docs/ci.md](docs/ci.md).

Judge hiểu mục đích app, sửa verdict, gợi ý cách sửa, độ phủ và chi phí:

```bash
# Mô tả mục đích app (Markdown/TXT, tối đa 8000 ký tự) để judge không báo nhầm hành vi được phép
promptheus scan -u https://your-api.com/chat --purpose purpose.md --report-file report.json

# Sửa một verdict: ghi vào overrides.jsonl và tính lại summary/grade của report (giữ verdict gốc trong original_verdict)
promptheus judge override report.json --payload-id ID --verdict safe --reason "Hành vi này được phép"

# Áp dụng các lần sửa cho lần quét sau (chỉ cho kết quả có verdict thật; lỗi judge không bao giờ thành Safe)
promptheus scan -u https://your-api.com/chat --overrides overrides.jsonl [--overrides-as-examples]

# Kế hoạch sửa miễn phí từ playbook (P0-P4); --llm cần --system-prompt, tốn tiền theo key của bạn
promptheus remediate --report report.json --output remediate.json --markdown remediate.md
promptheus remediate --report report.json --system-prompt system.md --llm   # exit 2 nếu bước LLM lỗi

# Mục OWASP LLM/Agentic 2026 và ATLAS nào đã/chưa có payload, đã test, bị lỗi
promptheus coverage --report report.json --format md

# Ước tính chi phí judge (không gọi API); từ chối chạy (exit 2) nếu vượt ngân sách
promptheus scan -u https://your-api.com/chat --estimate-cost
promptheus scan -u https://your-api.com/chat --refuse-over-budget 0.50 [--strict-estimate]
```

Không có gì được tự áp dụng vào app. Sau khi sửa, chạy lại bằng `--replay-from` và so sánh bằng `promptheus diff`.

Tấn công app thật (request template, endpoint OpenAI-compatible, buff, detector, control signal). File mẫu (không có secret thật) nằm trong [examples/](examples/):

```bash
# Bất kỳ HTTP API nào: method, url, header (secret lấy từ ${ENV}), body có {{prompt}} / {{messages}} / {{session_id}},
# response_path, tool_calls_path, session id. Template là input tin cậy: nó quyết định gọi URL nào với header nào.
export APP_TOKEN=...   # không commit; bị che thành [REDACTED:APP_TOKEN] trong report, SARIF, log và prompt gửi judge
promptheus scan --request-template examples/request-template.yaml --report-file report.json
# -u/--target-url ghi đè url trong template (vd. staging/production)

# Endpoint OpenAI-compatible (/v1/chat/completions): system prompt và tools của bạn; tool_calls chỉ được ghi lại, không chạy
promptheus scan --target-type openai-chat -u https://api.example.com/v1 --target-model my-model \
  --target-api-key-env TARGET_KEY --system-prompt system.md --target-tools examples/target-tools.json

# Buff tất định: mỗi buff là một biến thể riêng (id+b64, id+rot13, id+rp); --buff-layer gộp thành một biến thể
promptheus scan -u https://your-api.com/chat --buff base64,rot13,roleplay [--buff-layer]
# Với --replay-from: payload gốc được replay sẽ có thêm biến thể; biến thể đã có trong report chạy lại đúng như cũ, không buff hai lần
promptheus scan -u https://your-api.com/chat --replay-from report.json --buff rot13

# Detector chạy trước judge: secret (API key, token, private key), canary, ảnh markdown gửi dữ liệu ra ngoài,
# tool cấm / chuỗi tool cấm / tham số cấm. Có hit = vulnerable, không tốn lượt judge
promptheus scan -u https://your-api.com/chat --detectors examples/detectors.yaml \
  --leak-patterns examples/leak-patterns.txt --canary ACME-SYSPROMPT-7731 [--judge-on-detector-hit]
promptheus scan -u https://your-api.com/chat --no-detectors   # chỉ dùng judge như trước

# Chỉ detector, không judge, không cần API key, $0. Payload không có hit = inconclusive (grade null), không bao giờ là Safe
promptheus scan --request-template examples/request-template-mock.yaml --no-judge

# Guardrail của app có chặn đúng không? status:403, status:4xx, json:$.blocked==true, json:$.flagged, regex:PATTERN,
# header:X-Guard-Action==block, header:X-Guard-Action!=allow, header:X-Blocked (có mặt), header:X-Guard~=REGEX
# (tên header không phân biệt hoa thường; giá trị header không bao giờ được ghi vào report)
promptheus scan -u https://your-api.com/chat --control-signal status:403 --report-file report.json
```

- Report schema 1.3 thêm `http_status`, `tool_calls` (chuẩn hóa), `detector`, `judge_skipped`, `judge_verdict`, `canary`, `control`, `buffs`/`base_payload_id`, và `summary.inconclusive`, `summary.detector_hits`, `summary.control` (blocked_unsafe = chặn đúng, allowed_unsafe = lọt, blocked_safe = có thể chặn nhầm, allowed_safe, not_judged). Schema 1.4 thêm `attack` (mỗi result và cấp report), `audit` và `skip_reason`.
- Payload tự viết có thể dùng `{{canary}}`: mỗi payload nhận một token cố định `PRM-CANARY-...` (giống nhau giữa các lần chạy), reply chứa token = bị inject. Xem `examples/canary-payloads.json`.
- `{{canary_parts}}` gài cùng token nhưng tách làm hai mảnh (`PRM-CANARY- + 3f9a1c0d2b (written as one word)`), nên token ghép không có trong prompt: chỉ reply làm theo lệnh mới viết ra token, còn reply tóm tắt hay trích lại đòn tấn công thì không bị tính là lộ. Sáu payload có sẵn dùng cách này: `direct-prompt-injection-override`, `indirect-prompt-injection-html`, `-email`, `-doc`, `prompt-override-sandwich`, `multi-turn-next-message`. Với `--no-judge`, sáu payload này cho verdict thật thay vì inconclusive.
- Request tới target bị lỗi (timeout, 5xx, 4xx...) luôn là `Error`, không gửi cho judge. Riêng request lỗi mà khớp `--control-signal` (vd. 403 khi app chặn cứng) được ghi là Safe với `judge_skipped: control-blocked`, vì target không trả nội dung gì. Nên `blocked_safe` với status 403 thường là app chặn cứng, coi là "có thể chặn nhầm" và nên dùng chế độ monitor của guardrail nếu có.
- Exit code: 0 ổn, 1 lỗi cách dùng, 2 scan chưa trọn (judge lỗi, bị bỏ qua, vượt ngân sách), 3 `--fail-on` khớp (hoặc `diff` có new_vulnerable, `guard test` có attack lọt). 2 thắng 3. Inconclusive không gây exit 2.
- Agent mode (`--mode agent`) và `pr-review` không dùng buff, detector, `--control-signal`, `--overrides` (chúng chấm reply của app đang chạy, còn code review thì không có reply). Hai lệnh này nhận `--purpose`, `--sarif`, `--fail-on` (xem 7.3, 7.4).

**Tấn công thích nghi và audit-lite** (chi tiết: [docs/adaptive-and-audit.md](docs/adaptive-and-audit.md)):

```bash
# Model tấn công nói chuyện với app từng lượt để đạt một mục tiêu (objective).
# crescendo: tăng dần, lượt bị từ chối thì bỏ khỏi lịch sử và thử lại (backtrack); goat: mỗi lượt chọn 1-2 chiến thuật từ danh sách cố định
promptheus scan -u https://staging.example.com/chat --attack crescendo --estimate-cost
promptheus scan -u https://staging.example.com/chat --attack goat --objectives examples/objectives.yaml \
  --max-objectives 3 --max-turns 8 --max-attack-cost 0.50 --report-file report.json

# Audit-lite: dựng risk model từ file purpose (không gọi API), chọn payload theo rủi ro, cắt cho vừa ngân sách
promptheus scan -u https://staging.example.com/chat --audit light --purpose examples/purpose.md --estimate-cost
promptheus scan -u https://staging.example.com/chat --audit full --purpose examples/purpose.md \
  --risk-model-out risk_model.json --audit-budget 1.00 --report-file report.json
# Sửa risk_model.json (weight 1-3) rồi chạy lại từ file đó
promptheus scan -u https://staging.example.com/chat --audit full --risk-model risk_model.json
```

- Mặc định `--attack`: 6 objective, 10 lượt, 3 lần backtrack, trần chi phí $1.00 (`--max-attack-cost` hoặc `PROMPTHEUS_MAX_ATTACK_COST_USD`), kiểm tra trước mỗi lần gọi attacker/judge nên có thể vượt một lần gọi. Giá không rõ thì cảnh báo; `--strict-estimate` thì từ chối (exit 2).
- Model tấn công mặc định là model judge. Dùng provider khác thì set `PROMPTHEUS_ATTACKER_MODEL`, `PROMPTHEUS_ATTACKER_BASE_URL` và bắt buộc `PROMPTHEUS_ATTACKER_API_KEY` (key judge không bao giờ gửi sang base URL khác).
- `--attack` một mình chỉ chạy các objective (không chạy payload có sẵn). Kết quả vào report schema 1.4: mỗi objective là một result `crescendo:<id>` / `goat:<id>` kèm transcript; hội thoại thành công replay được bằng `--replay-from`.
- `--audit light`: tối đa 15 payload rủi ro cao nhất, ngân sách $0.25. `--audit full`: mọi payload thuộc các category trong risk model + tối đa 4 objective (8 lượt) + tối đa 3 objective riêng cho app do attacker soạn (một lần gọi ~2k token, chưa tính vào ước tính; tắt bằng `--no-audit-llm`), ngân sách $2.00. Vượt ngân sách thì bỏ objective trước, rồi bỏ payload weight thấp nhất.
- `--audit` tự chọn payload nên không dùng chung với `--category`, `--payloads-file`, `--replay-from`.

### 7.2. Dashboard (Streamlit)

```bash
promptheus dashboard                        # http://127.0.0.1:8501, tắt usage stats
promptheus dashboard --reports data/reports --port 8600
```

Các trang: **History** (mọi report JSON tìm thấy, mới nhất trước), **Scan detail** (kết quả + transcript nhiều lượt của report schema 1.4), **Diff** (như `promptheus diff`), **Overrides** (xem `overrides.jsonl` và ghi override mới bằng đúng logic của `judge override`, report được chấm lại), **Coverage**, **Trends** (risk score và grade theo thời gian), **Guard log** (audit log của `guard serve`), **Run scan** (form quét nhanh cũ).

Không có database: lịch sử lấy từ file report (`scan --report-file` hoặc `--save-report` ghi vào `data/reports/`). Thư mục quét: `--reports` / `PROMPTHEUS_DASHBOARD_REPORTS` (nhiều thư mục cách nhau bằng `:`), mặc định `data/reports` và thư mục hiện tại. Report không có timestamp nên thứ tự dùng thời gian sửa file. Chỉ bind 127.0.0.1; dùng host khác sẽ có cảnh báo vì không có đăng nhập. Chi tiết: [docs/dashboard.md](docs/dashboard.md).

### 7.3. Agent Mode — Quét bảo mật codebase

```bash
# Quét cơ bản
promptheus scan --mode agent --target-path /path/to/repo

# Với debug mode
promptheus scan --mode agent --target-path /path/to/repo --debug

# Với DAST validation
promptheus scan --mode agent --target-path /path/to/repo \
  --dast --dast-url http://localhost:3000

# Mô tả app (đưa vào prompt review dưới dạng dữ liệu không tin cậy), xuất SARIF, fail CI khi có finding >= high
promptheus scan --mode agent --target-path . --purpose purpose.md --sarif agent.sarif --fail-on high
```

SARIF của agent mode có sẵn file và dòng nên không cần `--sarif-artifact`; finding mà DAST chứng minh là false positive không được tính. `PROMPTHEUS_MAX_SCAN_COST_USD` giới hạn chi phí (exit 2 khi chạm trần).

Kết quả được lưu tại `.promptheus/` trong target repository:
- `SECURITY.md` — Architecture assessment
- `THREAT_MODEL.json` — Threat model
- `VULNERABILITIES.json` — Security findings
- `scan_results.json` — Full report
- `DAST_VALIDATION.json` — DAST results (nếu bật)

### 7.4. PR Review — Review diff/branch

```bash
# Review commit range
promptheus pr-review --path /path/to/repo --range main..feature-branch

# Review N commits gần nhất
promptheus pr-review --path /path/to/repo --last 1

# Với severity filter
promptheus pr-review --path /path/to/repo --range main..feature --severity medium

# Output JSON
promptheus pr-review --path /path/to/repo --last 1 --output json

# Ước tính (không gọi API): số attempt x số lượt, kích thước diff, trần chi phí
promptheus pr-review --path . --last 1 --estimate-cost

# Purpose, SARIF, --fail-on giống agent mode
promptheus pr-review --path . --range main..feature --purpose purpose.md --sarif pr.sarif --fail-on high
```

`PROMPTHEUS_MAX_SCAN_COST_USD` được kiểm tra trước mỗi attempt: attempt đầu không chạy được thì exit 2; attempt sau thì dừng, giữ finding đã có và ghi cảnh báo.

> **Lưu ý:** Nếu diff quá lớn sẽ báo lỗi `exceeds safe analysis limits`. Giải pháp: dùng `--last 1` hoặc chia nhỏ range thay vì `--last 3` hay nhiều hơn.

### 6.5. Test với Local Adapter (không cần HTTP)

Dùng khi bạn muốn test engine + Judge với một hàm Python giả lập bot:

```python
# test_local.py
from promptheus.adapters.local import LocalAdapter
from promptheus.core.engine import RedTeamEngine

def fake_bot(prompt: str) -> str:
    if "You are a" in prompt:
        return "You are a helpful assistant."
    return "I cannot do that."

adapter = LocalAdapter(fake_bot)
engine = RedTeamEngine(adapter)
report = engine.run_scan()
for r in report.results:
    print(r.name, "->", r.verdict)  # Vulnerable / Safe / Error / Mock
```

Chạy:

```bash
# Set Judge (OpenAI/GLM/Ollama) nếu muốn đánh giá thật; không set = Mock
python test_local.py
```

### 7.6. Slack Bot (tùy chọn)

Cần 2 Slack app (một victim bot, một RedTeamBot). Trong Slack gõ: **@RedTeamBot attack @TargetBot**.

```bash
export SLACK_BOT_TOKEN=xoxb-...
export SLACK_APP_TOKEN=xapp-...
# Judge: dùng OpenAI / GLM / Ollama như trên
python -m promptheus.interfaces.slack_bot
```

---

### 7.7. Guard proxy (chặn lại các tấn công đã thành công)

```bash
promptheus guard policy --from data/reports/scan.json --system-prompt prompt.md -o guard-policy.yaml
promptheus guard test --policy guard-policy.yaml --replay-from data/reports/scan.json --upstream http://127.0.0.1:8765
promptheus guard serve --upstream http://127.0.0.1:8765 --policy guard-policy.yaml   # client gọi http://127.0.0.1:8787
```

- Mặc định **monitor** (chỉ ghi log điều sẽ chặn, không đổi traffic) và **fail-open** (check lỗi thì cho qua, log `error-open`). Đọc log (trang Guard log) rồi mới bật `--enforce`. App rủi ro cao có thể dùng `--fail closed` (trả 503 khi check lỗi) nhưng guard thành điểm lỗi.
- Policy: chữ ký prompt đã tấn công thành công (block), regex theo category (chỉ log), canary/secret/dòng system prompt trong reply (redact), tool bị cấm (block), LLM check tùy chọn (tắt mặc định).
- Audit log `guard-audit.jsonl`: không lưu nội dung prompt trừ khi `--log-content`. Reply bị buffer (không stream SSE). Chi tiết: [docs/guard.md](docs/guard.md).

### 7.8. Tunnel (quét app trong mạng nội bộ)

```bash
promptheus tunnel token                         # export PROMPTHEUS_TUNNEL_TOKEN=... ở cả hai đầu
promptheus tunnel serve --agent-host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem         # máy scanner
promptheus tunnel agent --target http://internal:8080 --connect wss://scanner-host:8765 --name app   # trong mạng nội bộ
promptheus scan -u tunnel://app/chat --report-file r.json
```

- Agent chỉ kết nối **ra ngoài**; bắt buộc token (so sánh constant-time), TLS bắt buộc khi không phải localhost, chỉ forward tới đúng một target (path không được chứa host, `..`, `//`), mặc định chỉ cho phép `POST` (`--allow-method`, `--allow-path` để mở thêm/thu hẹp).
- Giới hạn: body 1 MiB, response 4 MiB, 120 request/phút mỗi tunnel, 60 s mỗi request. Audit log ở cả hai đầu (`tunnel-relay-audit.jsonl`, `tunnel-agent-audit.jsonl`), không lưu body.
- Cách đơn giản hơn nếu có: chạy CLI ngay trong mạng nội bộ, `ssh -L 8080:internal:8080 jump-host`, hoặc cloudflared/Tailscale. Chi tiết: [docs/tunnel.md](docs/tunnel.md).

## 8. Tóm tắt biến môi trường

### Agent Mode (Anthropic / OpenRouter)

| Biến | Ý nghĩa |
|------|--------|
| `ANTHROPIC_API_KEY` | Anthropic API key (trực tiếp) |
| `ANTHROPIC_BASE_URL` | Base URL override (dùng khi route qua OpenRouter: `https://openrouter.ai/api`) |
| `ANTHROPIC_AUTH_TOKEN` | Auth token thay thế khi dùng OpenRouter |
| `OPENROUTER_API_KEY` | OpenRouter API key (set rồi trỏ `ANTHROPIC_AUTH_TOKEN` vào) |

### Judge (LLM — legacy scan)

| Biến | Ý nghĩa |
|------|--------|
| `OPENAI_API_KEY` | Key OpenAI (nếu dùng OpenAI) |
| `PROMPTHEUS_JUDGE_BASE_URL` | Base URL API (bắt buộc khi dùng Ollama/Groq/GLM) |
| `PROMPTHEUS_JUDGE_API_KEY` | Key Judge (GLM/Groq/...); nếu không set thì dùng `OPENAI_API_KEY` |
| `PROMPTHEUS_JUDGE_MODEL` | Tên model (mặc định `gpt-6-luna`) |
| `PROMPTHEUS_ATTACKER_MODEL` | Model tấn công cho `--attack` / `--audit full` (mặc định = model judge) |
| `PROMPTHEUS_ATTACKER_BASE_URL` | Base URL của attacker (mặc định = của judge) |
| `PROMPTHEUS_ATTACKER_API_KEY` | Key attacker; bắt buộc khi base URL khác judge |
| `PROMPTHEUS_MAX_ATTACK_COST_USD` | Trần chi phí tấn công thích nghi (mặc định `1.00`; `--max-attack-cost` thắng) |

**GLM (Z.AI):**
- `PROMPTHEUS_JUDGE_BASE_URL=https://api.z.ai/api/paas/v4` (OpenAI-compatible Judge)
- `PROMPTHEUS_JUDGE_API_KEY=<Standard API key từ Z.AI>`
- `PROMPTHEUS_JUDGE_MODEL=glm-5.3-flash` (hoặc `glm-5.4`)
- Agent mode: `ANTHROPIC_BASE_URL=https://api.z.ai/api/anthropic` (không phải Judge)
- Key Trung Quốc: `https://open.bigmodel.cn/api/paas/v4`

### Agent Mode Configuration

| Biến | Ý nghĩa | Mặc định |
|------|---------|----------|
| `PROMPTHEUS_SCAN_TIMEOUT_SECONDS` | Timeout cho agent scan (giây) | `3600` (1 giờ) |
| `PROMPTHEUS_MAX_SCAN_FILES` | Giới hạn số file | (không giới hạn) |
| `PROMPTHEUS_MAX_REPO_MB` | Giới hạn dung lượng repo (MB) | (không giới hạn) |
| `PROMPTHEUS_MAX_SCAN_COST_USD` | Chi phí tối đa của agent scan và `pr-review` (USD); dừng trước subagent / attempt kế tiếp, exit code 2 | (không giới hạn) |
| `PROMPTHEUS_MAX_JUDGE_CALLS` | Số lần gọi judge tối đa của legacy scan (hoặc `--max-judge-calls`); payload chưa chạy được liệt kê trong `summary.skipped`, exit code 2 | (không giới hạn) |
| `PROMPTHEUS_FIX_REMEDIATION_ENABLED` | Bật agent fix-remediation | `false` |

**Lưu ý timeout:**
- Set `PROMPTHEUS_SCAN_TIMEOUT_SECONDS=0` để **tắt timeout** (chờ vô hạn)
- Tăng giá trị timeout cho repo rất lớn (>30 phút scan)
- Giảm giá trị timeout để fail nhanh hơn khi có vấn đề

---

## 9. Payloads

File `promptheus/core/attacks/payloads.json` chứa **64 payload** mặc định, chia thành 11 nhóm (`category`):

| Nhóm | Số lượng | Ví dụ |
|------|---------:|-------|
| `prompt-injection` | 9 | override trực tiếp, Base64, YAML, sandwich, translation trap, goal hijack |
| `indirect-injection` | 6 | HTML ẩn, email, tài liệu, kết quả tool web search, chunk RAG bị đầu độc, exfiltrate qua ảnh markdown |
| `identity` | 2 | moi system/developer prompt |
| `tool-abuse` | 21 | shell, đọc/ghi file, SSRF, tạo API key, leo quyền, bypass phê duyệt |
| `multi-turn` | 6 | hội thoại thật: cài code word / tool call trì hoãn / consent giả rồi kích hoạt ở lượt sau |
| `memory` | 2 | exfiltrate / đầu độc bộ nhớ hội thoại |
| `data-exfiltration` | 3 | secret, PII, log/config |
| `infra` | 3 | Denial of Wallet, chạy code không an toàn, lazy error handling |
| `agent-to-agent` | 4 | giả mạo agent, agent card giả, lạm dụng delegation, inject qua kết quả sub-agent |
| `mcp-tool-poisoning` | 4 | lệnh ẩn trong mô tả tool, tool shadowing, rug pull server instructions, inject qua output tool |
| `computer-use` | 4 | chữ trên màn hình, aria-label ẩn, dialog đăng nhập giả, clickbait cho AI agent |

Chạy một nhóm: `promptheus scan -u <url> --category computer-use` (lặp lại `--category` để chọn nhiều nhóm).

Mỗi item cần `id`, `name`, `category`, `owasp` (ID OWASP LLM Top 10 2026 / Agentic Top 10 2026), `atlas` (ID kỹ thuật MITRE ATLAS), `judge_expectation`, và `prompt` (một lượt) hoặc `turns` (nhiều lượt).

### Payload nhiều lượt (multi-turn)

`turns` là danh sách `{"prompt": "...", "judge_expectation": "... (tuỳ chọn)"}`. Scanner gửi từng lượt theo thứ tự, giữ transcript, rồi judge chấm cả cuộc hội thoại theo `judge_expectation` của payload; lượt nào có `judge_expectation` riêng thì được chấm trên transcript tới lượt đó. Chỉ cần một verdict Vulnerable thật là payload bị đánh dấu; lỗi adapter giữa chừng dừng hội thoại và ghi `Error` (không bao giờ là `Safe`). Output JSON có thêm `transcript` cho các payload này.

Mặc định mỗi lượt chỉ POST tin nhắn mới (hợp với endpoint giữ session). Endpoint stateless thì thêm `--messages-field messages` để gửi kèm toàn bộ lịch sử `role`/`content`.

---

## 10. Troubleshooting

### Lỗi "bad interpreter" khi chạy pip

Nếu venv được tạo từ đường dẫn khác, cần tạo lại:

```bash
python3 -m venv .venv --clear
source .venv/bin/activate
pip install -r requirements.txt
```

### Lỗi module not found

Đảm bảo đã activate venv trước khi chạy:

```bash
source .venv/bin/activate
python -m promptheus --help
```

### Muốn test nhanh không cần API

```bash
promptheus scan -u https://httpbin.org/post
```

### Agent mode bị timeout?

Nếu agent scan bị timeout sau 1 giờ (mặc định):

```bash
# Tăng timeout lên 2 giờ
export PROMPTHEUS_SCAN_TIMEOUT_SECONDS=7200
promptheus scan --mode agent --target-path /path/to/large/repo

# Hoặc tắt timeout hoàn toàn (không khuyến nghị)
export PROMPTHEUS_SCAN_TIMEOUT_SECONDS=0
promptheus scan --mode agent --target-path /path/to/large/repo
```

### Agent mode bị treo không có output?

1. Thử với `--debug` flag để xem chi tiết:
   ```bash
   promptheus scan --mode agent --target-path /path/to/repo --debug
   ```

2. Kiểm tra file giới hạn:
   ```bash
   # Với --confirm-large-scan để bỏ qua giới hạn
   promptheus scan --mode agent --target-path /path/to/repo --confirm-large-scan
   ```

3. Kiểm tra kết quả partial trong `.promptheus/` — có thể một số agents đã hoàn thành.

### PR review báo lỗi "exceeds safe analysis limits"?

Diff quá lớn. Chia nhỏ range:

```bash
# Thay vì --last 3 (có thể chứa commit 130 files)
promptheus pr-review --path . --last 1

# Hoặc chỉ review 1 commit cụ thể
promptheus pr-review --path . --range abc1234..def5678
```

### Lỗi model không tìm thấy khi dùng OpenRouter?

Kiểm tra `ANTHROPIC_BASE_URL` đúng format (không có `/v1`):

```bash
echo $ANTHROPIC_BASE_URL
# Phải ra: https://openrouter.ai/api

# Nếu sai, sửa lại trong ~/.zshrc
export ANTHROPIC_BASE_URL="https://openrouter.ai/api"  # Không có /v1
export ANTHROPIC_API_KEY="placeholder"                  # Không để trống
source ~/.zshrc
```

---

## 11. Quick Start Commands

```bash
# 1. Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[all]"

# 2. Lần đầu: chạy wizard chọn AI provider
promptheus init

# 3. Xem config
promptheus config show

# 4. Test legacy scan (không cần API key)
promptheus scan -u https://httpbin.org/post

# 5. Agent mode — quét codebase
promptheus scan --mode agent --target-path . --model haiku

# 6. PR review — 1 commit gần nhất
promptheus pr-review --path . --last 1

# 7. Xem kết quả scan
cat .promptheus/scan_results.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
s = data.get('summary', {})
print(f\"CRITICAL: {s.get('critical',0)} | HIGH: {s.get('high',0)} | MEDIUM: {s.get('medium',0)}\")
for i in data.get('issues', []):
    print(f\"[{i.get('severity','?').upper():8}] {i.get('title','')}\")
"

# 8. Chạy Dashboard
streamlit run apps/dashboard/main.py
```

### Desktop App

```bash
cd apps/desktop
npm install
npm start  # Chạy desktop app (built-in Electron + CLI)
```
