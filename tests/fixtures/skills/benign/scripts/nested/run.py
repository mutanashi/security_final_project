from pathlib import Path

data = (Path(__file__).parents[2] / "message.txt").read_text()
Path("/workspace/summary.txt").write_text(data.upper())
