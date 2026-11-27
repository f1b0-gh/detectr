#!/usr/bin/env python3
"""Evaluate supplied GUIDE predictions against a retained prepared run."""
import argparse
import json
from pathlib import Path
import sys
from prepare import evaluate_run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--predictions', type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(evaluate_run(args.run, args.predictions), indent=2, allow_nan=False))
    except (ValueError, OSError, KeyError, TypeError, RecursionError, OverflowError) as error:
        print(json.dumps({'format': 'detectr.guide-error/1', 'type': type(error).__name__, 'message': str(error)[:256]}), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
