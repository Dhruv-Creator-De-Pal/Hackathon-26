"""Entry point for the Gmail email checker."""

import json

from .check_point import run_checks


def main():
    print("Starting email checks. Press Ctrl+C to stop.", flush=True)

    try:
        for result in run_checks():
            output = {
                "id": result["id"],
                "from": result["from"],
                "domain": result["domain"],
                "origin_ip": result["origin_ip"],
                "geolocation": result["geolocation"],
                "network_organization": result["network_organization"],
                "score": result["score"],
                "findings": result["findings"],
                "links": result["links"],
            }
            print(json.dumps(output, indent=2, default=str), flush=True)
    except KeyboardInterrupt:
        print("\nEmail checks stopped.")


if __name__ == "__main__":
    main()
