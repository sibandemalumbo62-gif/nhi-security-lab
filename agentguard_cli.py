
"""Command-line interface for the AgentGuard NHI security lab."""

import argparse


def main():
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard NHI and AI security laboratory"
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "demo",
        help="Run the harmless Day 5 containment simulation"
    )

    args = parser.parse_args()

    if args.command == "demo":
        from examples.run_simulation import main as run_demo
        run_demo()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
