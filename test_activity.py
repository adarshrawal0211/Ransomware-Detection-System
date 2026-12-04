from pathlib import Path
import time

test_folder = Path(__file__).parent / "test_files"
test_folder.mkdir(exist_ok=True)

print("Creating harmless test files...")

for i in range(1, 31):
    file_path = test_folder / f"demo_{i}.txt"
    file_path.write_text(
        f"This is harmless test data for file number {i}.\n",
        encoding="utf-8"
    )
    time.sleep(0.1)

print("Finished creating 30 test files.")