"""Command line interface."""
import argparse
from pathlib import Path
from .scanner import scan_skill
from .report import write_reports, write_summary

def main(argv=None):
    parser=argparse.ArgumentParser(prog="skillguard",description="Static-only AI Skill security inspection")
    sub=parser.add_subparsers(dest="command",required=True)
    scan=sub.add_parser("scan"); scan.add_argument("target"); scan.add_argument("--output",default="reports"); scan.add_argument("--format",choices=("all","json","markdown"),default="all"); scan.add_argument("--language",nargs="+",default=["zh-TW","en"])
    batch=sub.add_parser("batch"); batch.add_argument("target"); batch.add_argument("--output",default="reports")
    args=parser.parse_args(argv)
    try:
        target=Path(args.target)
        if args.command=="scan":
            result=scan_skill(target); langs=args.language if args.format!="json" else []
            paths=write_reports(result,args.output,langs,args.format!="markdown"); print("SkillGuard Static Analysis\n\nAnalysis completed.\n\nStatus:",result["status"]); print("Reports:"); [print("-",p) for p in paths]
        else:
            results=[]
            for d in sorted(target.iterdir()):
                if d.is_dir() and d.name not in ("__pycache__",):
                    for skill in sorted(d.iterdir()) if d.name in ("benign","malicious") else [d]:
                        if skill.is_dir():
                            try: results.append(scan_skill(skill)); write_reports(results[-1],args.output)
                            except (OSError,ValueError) as exc: print(f"Skipped {skill}: {exc}")
            write_summary(results,args.output); print(f"Scanned {len(results)} Skills; summary written to {args.output}")
        return 0
    except (OSError,ValueError) as exc:
        parser.exit(2,f"error: {exc}\n")
