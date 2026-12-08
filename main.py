import argparse
import json

from soc_toolkit.freshservice import create_incident_ticket
from soc_toolkit.log_analyzer import analyze_access_log, export_report, print_soc_summary
from soc_toolkit.misp_client import MispClient
from soc_toolkit.notifier import send_alert_email
from soc_toolkit.trendmicro import TrendMicroClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-toolkit",
        description="SOC Automation Toolkit — Log analysis, DoS detection, Ticketing, Alerts, Trend Micro EDR & MISP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. Log analyzer
    p_logs = sub.add_parser("logs", help="Analyze web server access logs and flag potential DoS IPs")
    p_logs.add_argument("--file", default="samples/access.log", help="Path to access.log file")
    p_logs.add_argument("--threshold", type=int, default=50, help="Request count threshold for DoS alert")
    p_logs.add_argument("--json", dest="json_out", help="Optional path to export JSON report")

    # 2. Freshservice ticket
    p_ticket = sub.add_parser("ticket", help="Create a security incident ticket in Freshservice")
    p_ticket.add_argument("--subject", required=True)
    p_ticket.add_argument("--description", required=True)
    p_ticket.add_argument("--email", required=True)
    p_ticket.add_argument("--priority", type=int, default=2)

    # 3. Email alert
    p_notify = sub.add_parser("notify", help="Send an automated SOC alert email via SMTP")
    p_notify.add_argument("--to", required=True)
    p_notify.add_argument("--subject", required=True)
    p_notify.add_argument("--body", required=True)

    # 4. Trend Micro Vision One
    p_trend = sub.add_parser("trend", help="Interact with Trend Micro Vision One API")
    p_trend.add_argument("--alerts", action="store_true", help="List recent Workbench alerts")
    p_trend.add_argument("--submit-file", help="Submit a suspicious file to Trend Micro Sandbox")
    p_trend.add_argument("--task-id", help="Check Sandbox analysis result by task ID")

    # 5. MISP Threat Intelligence
    p_misp = sub.add_parser("misp", help="Interact with MISP Threat Intelligence platform")
    p_misp.add_argument("--list", action="store_true", help="List recent MISP events")
    p_misp.add_argument("--create", help="Create a new MISP event with the given info title")

    return parser


def main():
    args = build_parser().parse_args()

    if args.command == "logs":
        report = analyze_access_log(args.file, dos_threshold=args.threshold)
        print_soc_summary(report)
        if args.json_out:
            export_report(report, args.json_out)

    elif args.command == "ticket":
        res = create_incident_ticket(args.subject, args.description, args.email, priority=args.priority)
        print(json.dumps(res, indent=2))

    elif args.command == "notify":
        send_alert_email(args.to, args.subject, args.body)
        print(f"[+] Alert email sent to {args.to}")

    elif args.command == "trend":
        client = TrendMicroClient()
        if args.alerts:
            print(json.dumps(client.list_workbench_alerts(), indent=2))
        elif args.submit_file:
            print(json.dumps(client.submit_file_to_sandbox(args.submit_file), indent=2))
        elif args.task_id:
            print(json.dumps(client.get_sandbox_result(args.task_id), indent=2))
        else:
            print("Specify --alerts, --submit-file, or --task-id.")

    elif args.command == "misp":
        client = MispClient()
        if args.list:
            print(json.dumps(client.list_events(), indent=2))
        elif args.create:
            print(json.dumps(client.create_event(args.create), indent=2))
        else:
            print("Specify --list or --create.")


if __name__ == "__main__":
    main()
