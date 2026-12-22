# AI Email Report Workflow

This folder is an optional reporting layer. It does not modify or import the
Gmail polling workflow; pass it the result from `check_email()` or a JSON export
of that result.

## Flow

```text
Email checker functions
        |
        v
All email data, findings, scores, and available/missing checks
        |
        v
Normalized report JSON
        |
        v
Ollama (local by default) or an explicitly configured compatible API
        |
        v
Validated AI summary + preserved original findings and score
        |
        v
Final JSON report + black-and-white corporate PDF
        |
        v
Repository root (both files saved there by default)
```

## What it produces

- A normalized JSON report containing raw message text, base64-preserved raw
  bytes, score, findings, links, authentication, location fields, and a
  completed/unavailable analysis checklist.
- An AI-written narrative with an executive summary, risk interpretation,
  recommendations, and limitations.
- A monochrome, print-friendly PDF with a formal analyst-report layout.

The original score and findings are preserved; the AI is instructed not to
change them. The PDF is advisory and explicitly notes the limits of GeoIP and
header-based origin estimates.

## Install

From the repository root:

```sh
python3 -m pip install -r backend/ai/requirements.txt
```

## Use directly with analyzer output

```python
from backend.ai import create_report
from backend.src.check_point import check_email

analysis = check_email(email_data)
files = create_report(analysis)
print(files["json"])
print(files["pdf"])
```

By default, the workflow uses local Ollama at `http://localhost:11434` with
model `qwen2.5:7b`. The configured model must already be available to Ollama.
Both output files are saved in the repository root by default. Use
`use_ai=False` to render a report without an AI service.

## Use the JSON command line

Save checker output with `write_input_json()` or provide a JSON object with the
same fields as `check_email()`. JSON and PDF output are saved to the repository
root by default:

```sh
python3 -m backend.ai path/to/email-analysis.json
```

Use `--output-dir path/to/folder` to choose another output directory. For a
PDF smoke test without calling Ollama:

```sh
python3 -m backend.ai path/to/email-analysis.json --no-ai
```

## Providers and privacy

Ollama is the default and keeps requests on the local machine. An OpenAI-
compatible endpoint can be configured explicitly:

```sh
python3 -m backend.ai path/to/email-analysis.json \
  --provider openai-compatible \
  --base-url https://your-approved-endpoint/v1 \
  --model your-model \
  --prompt-api-key
```

The API key is requested through a hidden terminal prompt; do not put it in
source code or JSON. Even when raw body content is omitted, the API receives
the normalized findings, scores, sender metadata, and extracted links. Review
the data and use only an endpoint approved for that information.
Raw email text is included in local Ollama requests by default. For an
OpenAI-compatible endpoint it is omitted unless `--include-raw` is provided.
Use `--omit-raw` to exclude it for either provider. Raw bytes remain preserved
in the generated JSON as base64, regardless of what is sent to the model.

The report's "not available" and limitation sections distinguish missing
analysis from negative findings. AI output is validated as JSON before being
included in a report.
