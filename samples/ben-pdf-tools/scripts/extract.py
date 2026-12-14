"""Print each page of a PDF as Markdown."""
import argparse

from pypdf import PdfReader


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf")
    ap.add_argument("--tables", action="store_true")
    args = ap.parse_args()
    for i, page in enumerate(PdfReader(args.pdf).pages, 1):
        print(f"## Page {i}\n\n{page.extract_text()}\n")


if __name__ == "__main__":
    main()
