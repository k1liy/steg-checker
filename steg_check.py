#!/usr/bin/env python3

import argparse
import sys
import os
import subprocess
import shutil
import json

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


def check_tool(name):
    return shutil.which(name) is not None


def run_tool(cmd, timeout=30):
    """run a command and return output"""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return '', 'timed out', 1
    except FileNotFoundError:
        return '', 'not installed', 127


def check_file_type(filepath):
    """run file command"""
    stdout, _, _ = run_tool(['file', '-b', filepath])
    return stdout


def check_strings(filepath, min_len=6):
    """run strings and look for interesting stuff"""
    stdout, _, _ = run_tool(['strings', '-n', str(min_len), filepath])
    if not stdout:
        return []

    lines = stdout.splitlines()
    interesting = []

    keywords = ['flag', 'ctf', 'password', 'secret', 'key', 'http', 'https',
                'ftp', 'ssh', 'user', 'admin', 'root', 'login', 'base64',
                'flag{', 'CTF{', 'picoCTF{', 'HTB{', 'THM{']

    for line in lines:
        line_lower = line.lower()
        if any(kw in line_lower for kw in keywords):
            interesting.append(line)
        elif len(line) > 20 and all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=' for c in line):
            interesting.append(f"[possible base64] {line}")

    return interesting if interesting else lines[:20]


def check_exiftool(filepath):
    """run exiftool for metadata"""
    if not check_tool('exiftool'):
        return None
    stdout, _, rc = run_tool(['exiftool', filepath])
    if rc != 0:
        return None
    return stdout


def check_binwalk(filepath):
    """run binwalk to find embedded files"""
    if not check_tool('binwalk'):
        return None
    stdout, _, rc = run_tool(['binwalk', filepath])
    if rc != 0:
        return None
    return stdout


def check_steghide(filepath, password=''):
    """try steghide extraction"""
    if not check_tool('steghide'):
        return None

    output_file = '/tmp/steg_extract_output.txt'
    if os.path.exists(output_file):
        os.remove(output_file)

    cmd = ['steghide', 'extract', '-sf', filepath, '-xf', output_file, '-f']
    if password:
        cmd.extend(['-p', password])
    else:
        cmd.extend(['-p', ''])

    _, stderr, rc = run_tool(cmd)

    if rc == 0 and os.path.exists(output_file):
        with open(output_file, 'r', errors='ignore') as f:
            content = f.read()
        os.remove(output_file)
        return content
    return None


def check_zsteg(filepath):
    """run zsteg for PNG/BMP steganography"""
    if not check_tool('zsteg'):
        return None

    ext = os.path.splitext(filepath)[1].lower()
    if ext not in ('.png', '.bmp'):
        return None

    stdout, _, rc = run_tool(['zsteg', filepath], timeout=15)
    if rc != 0:
        return None
    return stdout


def check_foremost(filepath):
    """run foremost to carve files"""
    if not check_tool('foremost'):
        return None

    output_dir = '/tmp/steg_foremost_output'
    if os.path.exists(output_dir):
        subprocess.run(['rm', '-rf', output_dir], capture_output=True)

    _, _, rc = run_tool(['foremost', '-i', filepath, '-o', output_dir, '-q'])

    if rc == 0 and os.path.exists(output_dir):
        found = []
        for root, dirs, files in os.walk(output_dir):
            for f in files:
                if f != 'audit.txt':
                    found.append(os.path.join(root, f))
        return found
    return None


def print_section(title, content, color=Fore.CYAN):
    """print a section with a header"""
    print(f"\n{color}{Style.BRIGHT}{title}{Style.RESET_ALL}")
    print(f"{'─' * 50}")
    if isinstance(content, list):
        for item in content[:30]:
            print(f"  {item}")
        if len(content) > 30:
            print(f"  ...and {len(content) - 30} more")
    elif content:
        for line in str(content).splitlines()[:30]:
            print(f"  {line}")
    else:
        print(f"  {Fore.YELLOW}nothing found{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="run steg analysis tools against a file and show everything in one report"
    )
    parser.add_argument('file', help='file to analyze')
    parser.add_argument('-p', '--password', default='', help='password for steghide')
    parser.add_argument('--passwords', help='file with passwords to try (one per line)')
    parser.add_argument('-v', '--verbose', action='store_true', help='show all strings, not just interesting ones')

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"{Fore.RED}file not found: {args.file}{Style.RESET_ALL}")
        sys.exit(1)

    filepath = os.path.abspath(args.file)
    filesize = os.path.getsize(filepath)

    print(f"\n{'=' * 55}")
    print(f"{Style.BRIGHT}{Fore.CYAN}  steg analysis: {os.path.basename(filepath)}{Style.RESET_ALL}")
    print(f"{'=' * 55}")
    print(f"  size: {filesize:,} bytes ({filesize/1024:.1f} KB)")

    # file type
    file_type = check_file_type(filepath)
    print_section("file type", file_type)

    # exiftool
    print(f"\n{Fore.CYAN}running exiftool...{Style.RESET_ALL}", end='', flush=True)
    exif = check_exiftool(filepath)
    if exif:
        interesting_fields = []
        for line in exif.splitlines():
            low = line.lower()
            if any(x in low for x in ['comment', 'description', 'artist', 'author',
                                        'copyright', 'title', 'subject', 'warning',
                                        'user', 'flag', 'secret', 'password', 'key']):
                interesting_fields.append(line)
        if interesting_fields:
            print_section("exiftool (interesting fields)", interesting_fields, Fore.GREEN)
        else:
            print_section("exiftool", "no interesting metadata found")
    else:
        print_section("exiftool", "not installed or failed")

    # strings
    print(f"\n{Fore.CYAN}running strings...{Style.RESET_ALL}", end='', flush=True)
    strings = check_strings(filepath, min_len=4 if args.verbose else 6)
    print_section("strings", strings)

    # binwalk
    print(f"\n{Fore.CYAN}running binwalk...{Style.RESET_ALL}", end='', flush=True)
    binwalk = check_binwalk(filepath)
    print_section("binwalk", binwalk)

    # steghide
    ext = os.path.splitext(filepath)[1].lower()
    if ext in ('.jpg', '.jpeg', '.bmp', '.wav', '.au'):
        print(f"\n{Fore.CYAN}trying steghide...{Style.RESET_ALL}", end='', flush=True)

        if args.passwords:
            # try multiple passwords
            if os.path.exists(args.passwords):
                with open(args.passwords, 'r') as f:
                    passwords = [l.strip() for l in f if l.strip()]
                passwords.insert(0, '')  # try empty password first

                for pw in passwords:
                    result = check_steghide(filepath, pw)
                    if result:
                        pw_display = f'"{pw}"' if pw else '(empty)'
                        print_section(f"steghide (password: {pw_display})", result, Fore.GREEN)
                        break
                else:
                    print_section("steghide", f"tried {len(passwords)} passwords, none worked")
        else:
            result = check_steghide(filepath, args.password)
            if result:
                print_section("steghide extraction", result, Fore.GREEN)
            else:
                pw = f'"{args.password}"' if args.password else '(empty)'
                print_section("steghide", f"no data extracted with password {pw}")

    # zsteg
    if ext in ('.png', '.bmp'):
        print(f"\n{Fore.CYAN}running zsteg...{Style.RESET_ALL}", end='', flush=True)
        zsteg = check_zsteg(filepath)
        print_section("zsteg", zsteg)

    # summary
    print(f"\n{'=' * 55}")

    tools_status = {
        'file': True,
        'strings': True,
        'exiftool': check_tool('exiftool'),
        'binwalk': check_tool('binwalk'),
        'steghide': check_tool('steghide'),
        'zsteg': check_tool('zsteg'),
        'foremost': check_tool('foremost'),
    }

    missing = [k for k, v in tools_status.items() if not v]
    if missing:
        print(f"\n{Fore.YELLOW}missing tools: {', '.join(missing)}{Style.RESET_ALL}")
        print(f"install them: sudo apt install {' '.join(missing)}")

    print()


if __name__ == '__main__':
    main()
