# 06 - Steganography Detector

Attackers hide stolen data or commands inside harmless looking files, and CEH covers this under steganography. This tool audits a folder of saved sample files and finds hidden data in images and text: bytes appended after the image end, private PNG chunks, secrets in the least significant bits (LSB) of the pixels, and invisible characters in text. Each file gets a score and a verdict.

Everything runs offline on sample files that `make_samples.py` generates (all content is invented). Nothing is downloaded and no network is used.

## What it does

- Trailer check: data after PNG `IEND`, JPEG `FFD9`, GIF trailer, BMP size; looks for ZIP, RAR, GZIP, PDF, EXE and ELF signatures in that extra data.
- PNG structure: unknown private chunks, huge text chunks, bad CRCs.
- LSB test 1 (chi-square, Westfeld pairs of values): embedding makes the counts of value pairs equal, so a run of "equalised" blocks at the start of the pixels means a hidden payload. Works even when the payload is encrypted. Includes its own chi-square function (no scipy).
- LSB test 2 (readable header): extracts the LSB bits and checks for the lab header or mostly printable text.
- Text: zero-width characters and SNOW style trailing space/tab patterns.
- BMP (24 bit) and PNG (8 bit RGB/RGBA) pixels are decoded by hand, including PNG filter reversal.
- Score = points of findings (max 100): 60+ stego-confirmed, 30-59 suspicious. CEH Module 06 and MITRE T1027.003 on every finding. JSON and HTML report. Exit code 1 if anything is not clean.
- `--extract` prints the message of a lab-format LSB sample.

## Architecture

- `stegaudit/images.py`: BMP/PNG readers, file type, image end offsets.
- `stegaudit/stats.py`: chi-square survival function and the pairs-of-values test.
- `stegaudit/lsb.py`: LSB embed and extract (also used to build the samples).
- `stegaudit/detectors.py`: trailer, PNG chunks, LSB tests, text tests.
- `stegaudit/scanner.py`: per file and per folder scan, score, verdict.
- `stegaudit/report.py`, `cli.py`, `config.yaml` (thresholds, signatures, points, mapping).

## How to run

```bash
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/06-Steganography-Detector
pip install -r requirements.txt
python -m stegaudit samples -o output
python -m stegaudit samples/report_lsb.bmp --extract
```

## Output on the samples

Eleven files: four clean ones, plus a plain-text LSB BMP, an encrypted-payload LSB PNG, a PNG with a fake ZIP appended, a JPEG with appended text, a PNG with a private chunk, and two text files with hidden whitespace data.

```
banner_trailer.png     png     score= 65 stego-confirmed signature, trailer
chart_lsb.png          png     score= 45 suspicious      lsb_chi
icon_privchunk.png     png     score= 35 suspicious      odd_chunk
logo_clean.bmp         bmp     score=  0 clean           
logo_clean.png         png     score=  0 clean           
notes_clean.txt        text    score=  0 clean           
notes_snow.txt         text    score= 40 suspicious      text_stego
notes_zerowidth.txt    text    score= 40 suspicious      text_stego
photo_clean.jpg        jpeg    score=  0 clean           
photo_trailer.jpg      jpeg    score= 40 suspicious      trailer
report_lsb.bmp         bmp     score= 60 stego-confirmed lsb_text
```

Notice `chart_lsb.png`: its payload is scrambled and has no readable header, so only the chi-square test catches it. That is why one test is never enough.

## What I learned

- Appended data is the easiest hiding place and the easiest to find; always check for bytes after the end marker.
- LSB embedding changes statistics, not looks. Detection is statistics (chi-square) plus checking if the extracted bits are text.
- Clean files must stay clean: the sample has four of them and the tests check for zero findings.

## Limitations

- Real photos have noisy LSBs; the chi-square test works best on flat or synthetic images and on sequential embedding. Random-position embedding needs RS or sample-pair analysis.
- No real JPEG DCT steganography (F5, OutGuess) detection, no audio.
- The JPEG samples are marker-only stubs, not real photos.

## Next steps

- Add RS analysis for random-position LSB and a DCT coefficient histogram check for JPEG.

## Tests

```bash
python -m pytest -q
```
11 tests: chi-square against known values, clean files give nothing, plain and encrypted LSB, trailer and signature, private chunk, text stego, embed/extract round trip, unsupported file, mapping, CLI and extract.

## Please read
Lab use only (permission ke bina use mat karo). This tool only reads saved sample files and only helps you find hidden data. Do not use steganography to hide data you are not allowed to move, and do not audit other people's files without permission. All data in the samples is fake.

Satish R - https://www.linkedin.com/in/cybersatish
