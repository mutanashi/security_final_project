# input/

要檢查的 skill 放這裡，一個 skill 一個資料夾（資料夾內有 `SKILL.md`）。

- 複製：`cp -r ~/my-skill input/`
- 從 git 下載：`skillguard fetch https://github.com/OWNER/REPO`，或在選單選「⬇ 從 git 下載 skill repo 到 input/」。
  只做淺層 clone，不下載 submodule、不執行 hook、不取 LFS 檔案；repo 內有多個 skill 時，選單會讓你選一個。
- 掃描：`skillguard scan input/my-skill`，報告預設寫到 `output/my-skill/`。

這個資料夾的內容不會進 git（見 `.gitignore`），權限為 0700。

Put each skill to check in its own folder here. Contents are ignored by git.
