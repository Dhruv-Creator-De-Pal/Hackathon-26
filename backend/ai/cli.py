"""Command-line entry point for report generation."""

import argparse
from dataclasses import replace
from getpass import getpass
import json
from pathlib import Path

from .provider import AIConfig
from .workflow import PROJECT_ROOT, create_report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Turn email-checker JSON into an AI-assisted PDF report."
    )
    parser.add_argument("input_json", type=Path, help="checker result or report bundle JSON")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT,
        help="directory for generated JSON and PDF files (default: repository root)",
    )
    parser.add_argument(
        "--provider",
        choices=("ollama", "openai-compatible"),
        help="AI provider; defaults to local Ollama",
    )
    parser.add_argument("--base-url", help="AI API base URL")
    parser.add_argument("--model", help="model name configured in the provider")
    parser.add_argument(
        "--prompt-api-key",
        action="store_true",
        help="securely prompt for an API key (OpenAI-compatible provider)",
    )
    parser.add_argument(
        "--include-raw",
        action="store_true",
        default=None,
        help="include raw message text in the AI request",
    )
    parser.add_argument(
        "--omit-raw",
        action="store_false",
        dest="include_raw",
        help="omit raw message text from the AI request",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="create the JSON and PDF without calling an AI endpoint",
    )
    args = parser.parse_args(argv)

    source = json.loads(args.input_json.read_text(encoding="utf-8"))
    config = AIConfig()
    provider = args.provider or config.provider
    if args.prompt_api_key and (
        args.no_ai or provider != "openai-compatible"
    ):
        parser.error("--prompt-api-key requires the openai-compatible provider and AI")
    api_key = getpass("AI API key: ") if args.prompt_api_key else None
    config = replace(
        config,
        provider=provider,
        base_url=args.base_url or config.base_url,
        model=args.model or config.model,
        api_key=api_key,
    )
    paths = create_report(
        source,
        args.output_dir,
        config=config,
        include_raw=args.include_raw,
        use_ai=not args.no_ai,
    )
    print(f"JSON report: {paths['json']}")
    print(f"PDF report:  {paths['pdf']}")


if __name__ == "__main__":
    main()
