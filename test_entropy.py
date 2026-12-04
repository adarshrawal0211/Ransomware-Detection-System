
from pathlib import Path
import secrets

# Folder used by the project for testing
test_folder = Path("test_files")
test_folder.mkdir(exist_ok=True)

# Test 1: Normal readable text
normal_text = (
    "This is a normal document used for testing "
    "the ransomware detection system. "
    "It contains readable English text. "
) * 1000

(test_folder / "normal_text.txt").write_text(
    normal_text,
    encoding="utf-8"
)

# Test 2: Random-looking binary data
random_data = secrets.token_bytes(65536)

(test_folder / "random_data.bin").write_bytes(
    random_data
)

print("Entropy test files created successfully.")
