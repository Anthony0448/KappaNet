import os
import shutil
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

import requests
from tqdm import tqdm

DATASET_URL = "https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset"
DOWNLOAD_URL = "https://www.kaggle.com/api/v1/datasets/download/chethuhn/network-intrusion-dataset"

PREPFOLDER_PATH = (Path(__file__).resolve().parent / "../../data/prep").resolve()
RAWFOLDER_PATH = (Path(__file__).resolve().parent / "../../data/raw").resolve()

CHUNK_SIZE = 1024 * 1024


def download_dataset():
    """download the original dataset archive, keeping completed downloads"""

    PREPFOLDER_PATH.mkdir(parents=True, exist_ok=True)
    destination = PREPFOLDER_PATH / "network-intrusion-dataset.zip"
    temporary = destination.with_suffix(".zip.partial")

    # if file exists means the download was already completed
    if destination.exists():
        with ZipFile(destination):
            pass
        print("Dataset archive previously downloaded.")
        return destination

    # the default requests user agent returned 404 during testing
    with requests.get(
        DOWNLOAD_URL,
        headers={"User-Agent": "KappaNet/0.1"},
        stream=True,
        timeout=(30, 120),
    ) as response:
        content_type = response.headers.get("Content-Type", "").lower()
        if (
            response.status_code in (401, 403)
            or "text/html" in content_type
            or "application/json" in content_type
        ):
            raise ValueError(
                f"Kaggle did not provide an accessible ZIP (HTTP {response.status_code}).\n"
                f"Download the ZIP from {DATASET_URL}\n"
                f"and save it as {destination}, then run this step again."
            )
        response.raise_for_status()

        total = int(response.headers.get("Content-Length", 0)) or None
        with (
            temporary.open("wb") as output,
            tqdm(
                total=total,
                desc="Downloading",
                unit="B",
                unit_scale=True,
                unit_divisor=1024,
            ) as progress,
        ):
            for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
                output.write(chunk)
                progress.update(len(chunk))

            if total and not response.headers.get("Content-Encoding") and output.tell() != total:
                raise ValueError("Incomplete download. Run this step again.")

    # publish only a readable ZIP; interrupted downloads restart
    with ZipFile(temporary):
        pass
    temporary.replace(destination)
    return destination


def extract_dataset(archive):
    """extract original CSVs without replacing existing recordings"""

    RAWFOLDER_PATH.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive) as source:
        files = [
            member for member in source.infolist()
            if not member.is_dir() and member.filename.lower().endswith(".csv")
        ]
        if not files:
            raise ValueError("The dataset archive contains no CSV files.")

        # check every CSV path before writing any files
        pending = []
        for member in files:
            name = Path(member.filename.replace("\\", "/"))
            destination = (RAWFOLDER_PATH / name).resolve()
            if name.is_absolute() or ".." in name.parts or not destination.is_relative_to(
                RAWFOLDER_PATH.resolve()
            ):
                raise ValueError(f"Archive path escapes data/raw: {member.filename}")
            pending.append((member, destination))

        for member, destination in tqdm(
            pending, desc="Extracting", unit=" files"
        ):
            if destination.exists():
                if not destination.is_file():
                    raise ValueError(f"Expected a file: {destination}")
                tqdm.write(f"Skipped: {member.filename} already exists.")
                continue

            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_suffix(destination.suffix + ".partial")

            # reading through EOF also checks the ZIP member's checksum
            with source.open(member) as raw, temporary.open("wb") as output:
                shutil.copyfileobj(raw, output, length=CHUNK_SIZE)
            temporary.replace(destination)


def launch_download():
    """download and extract the intrusion dataset"""

    archive = download_dataset()
    extract_dataset(archive)

    print()
    print(f"Checkpoint: dataset CSVs are available in {RAWFOLDER_PATH}")
    print("Existing CSVs were preserved; skipped files were not verified.")
    print("Next, run from the project folder:")
    print("uv run python src/KappaNet/dataset.py data/raw --output data/reports/dataset.json")


def check():
    """show which CSV files are available"""

    files = sorted(
        file for file in RAWFOLDER_PATH.rglob("*")
        if file.is_file() and file.suffix.lower() == ".csv"
    )
    for file in files:
        print(f"{file.relative_to(RAWFOLDER_PATH)}: {file.stat().st_size:,} bytes")
    print(f"CSV files: {len(files)}")


def main():
    try:
        while True:
            if sys.stdout.isatty():
                os.system("cls" if os.name == "nt" else "clear")
            print("""
        [1] Download and extract dataset
        [2] Show downloaded CSV files

        [x] Exit
            """)

            cin = input("\t>> ").strip().lower()

            try:
                match cin:
                    case "1":
                        launch_download()
                    case "2":
                        check()
                    case "x":
                        break
                    case _:
                        print("Invalid input, try again.")
            except (requests.RequestException, OSError, ValueError, BadZipFile) as error:
                print(f"Unable to load dataset: {error}")

            input("\033[3mPress Enter to continue...\033[0m")
    except (KeyboardInterrupt, EOFError):
        print("\nStopped. Completed files are preserved; unfinished files restart next run.")


if __name__ == "__main__":
    main()
