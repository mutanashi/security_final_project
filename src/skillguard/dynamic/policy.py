"""Optional sandbox grants a user may add on top of the default deny-all policy."""

# name -> (zh-TW label, English label, warning shown next to the checkbox)
PERMISSIONS = {
    "network": ("允許網路連線", "Allow network access",
                "共享主機網路並允許 TCP connect；skill 可能外傳資料。"),
    "skill_write": ("允許寫入 skill 目錄（隔離副本）", "Allow writes to the skill directory (isolated copy)",
                    "寫入的是每次執行的暫存副本，不影響原始 skill 與快照。"),
    "workspace_exec": ("允許執行 workspace 中產生的檔案", "Allow executing files created in the workspace",
                       "skill 可下載或寫出程式後再執行。"),
    "host_env": ("保留主機環境變數", "Keep host environment variables",
                 "環境變數中的 token、密碼會暴露給 skill。"),
}


def parse_grants(names):
    grants = frozenset(names)
    unknown = grants - PERMISSIONS.keys()
    if unknown:
        raise ValueError(f"unknown sandbox permission: {', '.join(sorted(unknown))}")
    return grants
