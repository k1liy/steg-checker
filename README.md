# steg-checker

runs every common steganography tool against a file and gives you the results in one report. instead of manually running strings, exiftool, binwalk, steghide, and zsteg separately, just point this at the file.

built for CTF challenges where you get a suspicious image and need to figure out what's hidden in it.

## what it does

- identifies file type (magic bytes)
- runs strings and highlights interesting findings (flags, URLs, base64, passwords)
- exiftool for metadata (comments, descriptions, hidden fields)
- binwalk for embedded files
- steghide extraction (with optional password or password list)
- zsteg for PNG/BMP LSB steganography
- tells you which tools you're missing

## install

the python part needs almost nothing:

```
pip3 install colorama
```

but the power comes from the system tools. install what you can:

```
sudo apt install exiftool binwalk steghide foremost
```

zsteg is a ruby gem:

```
sudo gem install zsteg
```

on parrot, most of these should already be installed.

## usage

analyze a file:

```
python3 steg_check.py suspicious_image.jpg
```

try extracting with a password:

```
python3 steg_check.py image.jpg -p "secretpassword"
```

try multiple passwords from a file:

```
python3 steg_check.py image.jpg --passwords passwords.txt
```

verbose mode (show more strings output):

```
python3 steg_check.py image.png -v
```

## example output

```
=======================================================
  steg analysis: challenge.jpg
=======================================================
  size: 245,832 bytes (240.1 KB)

file type
──────────────────────────────────────────────────
  JPEG image data, JFIF standard 1.01

exiftool (interesting fields)
──────────────────────────────────────────────────
  Comment                         : flag_part1=aGVsbG8=
  Artist                          : c3RlZ19pc19mdW4=

strings
──────────────────────────────────────────────────
  [possible base64] aGVsbG9fd29ybGRfZmxhZw==
  flag{not_the_real_flag}
  password: opensesame

binwalk
──────────────────────────────────────────────────
  DECIMAL       HEXADECIMAL     DESCRIPTION
  0             0x0             JPEG image
  245700        0x3BF64         Zip archive data

steghide extraction
──────────────────────────────────────────────────
  found hidden data: flag{steganography_is_cool}
```

## tool requirements

| tool | what it does | install |
|---|---|---|
| file | identifies file type | pre-installed |
| strings | finds readable text | pre-installed |
| exiftool | reads metadata | `sudo apt install libimage-exiftool-perl` |
| binwalk | finds embedded files | `sudo apt install binwalk` |
| steghide | extracts hidden data from JPEG/BMP/WAV | `sudo apt install steghide` |
| zsteg | LSB steganography for PNG/BMP | `sudo gem install zsteg` |
| foremost | file carving | `sudo apt install foremost` |

the script works with whatever tools you have installed. it'll just skip the ones it can't find and tell you what's missing.

## all options

```
file               file to analyze (required)
-p, --password     password for steghide extraction
--passwords        file with passwords to try (one per line)
-v, --verbose      show all strings output, not just interesting ones
```
