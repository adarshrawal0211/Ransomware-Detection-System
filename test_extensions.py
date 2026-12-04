
from pathlib import Path

folder = Path("test_files")
folder.mkdir(exist_ok=True)

extensions = [
    ".txt",
    ".locked",
    ".encrypted",
    ".crypt",
    ".enc",
    ".lock",
    ".crypto",
    ".cryptolocker"
]

for extension in extensions:
    file_path = folder / f"test_document{extension}"
    file_path.write_text("This is a test file.", encoding="utf-8")

print("Extension test files created successfully.")
