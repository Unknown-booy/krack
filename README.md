# krack
========================================================================
 zipcrack.py -- a small self-contained ZIP password tester
========================================================================

 Version : 2.0
 Author  : (Kaleb.w)
 License : use at your own risk / educational
 Supports: ZipCrypto (legacy) and WinZip AES (AE-1 / AE-2)
 Platform: Linux, macOS, Windows (Python 3.9+)

------------------------------------------------------------------------
 1. NAME
------------------------------------------------------------------------

 zipcrack.py - test candidate passwords against an encrypted ZIP archive.


------------------------------------------------------------------------
 2. SYNOPSIS
------------------------------------------------------------------------

   python3 zipcrack.py ARCHIVE [options]

   python3 zipcrack.py test.zip --mode dict --wordlist rockyou.txt
   python3 zipcrack.py test.zip --mode brute --max-len 4
   python3 zipcrack.py test.zip --mode mask --mask "?u?l?l?l?d?d?d?d"


------------------------------------------------------------------------
 3. DESCRIPTION
------------------------------------------------------------------------

 zipcrack.py tries passwords against a single encrypted ZIP file. It
 supports three candidate sources (dictionary, brute force, mask) and
 can hand off the confirmed password to a real extraction step.

 It is NOT a hashcat replacement. It is a small, readable tool that
 shows how ZIP encryption is verified and how to check passwords
 quickly without decompressing the archive on every attempt.

 Two behaviours worth knowing up front:

   * Unencrypted archives are detected and refused immediately. The
     original v1 script would have reported the first candidate as
     "found" because zipfile ignores the password on unencrypted zips.

   * AES-encrypted archives require the optional 'pyzipper' package.
     ZipCrypto archives need nothing beyond the standard library.


------------------------------------------------------------------------
 4. REQUIREMENTS / INSTALL
------------------------------------------------------------------------

 Python 3.9 or newer  (3.9 needed for ProcessPoolExecutor.cancel_futures)

 Standard library only for ZipCrypto.

 For WinZip AES archives:

     pip install pyzipper

 Optional, for convenience:

     chmod +x zipcrack.py
     # then run as:  ./zipcrack.py test.zip --mode dict


------------------------------------------------------------------------
 5. ENCRYPTION TYPES
------------------------------------------------------------------------

 ZipCrypto  -- the "traditional" ZIP encryption (PKWARE). Weak by
               modern standards. Supported natively.

 WinZip AES -- compression method 99 in the central directory. Used
               by 7-Zip, WinZip, and many others when you pick "AES".
               Requires pyzipper.

 plain      -- not encrypted. zipcrack.py refuses to run.

 To find out which one your archive uses:

     zipinfo -v test.zip | grep -iE "compression method|encrypt|aes"

   * "compression method: 99"           -> WinZip AES
   * any other method + "encrypted: yes" -> ZipCrypto
   * "encrypted: no"                     -> plain


------------------------------------------------------------------------
 6. USAGE
------------------------------------------------------------------------

   zipcrack.py ARCHIVE [--mode dict|brute|mask] [options]

 The tool prints a short summary of the archive before starting:

     archive    : test.zip
     encryption : zipcrypto
     test file  : 'notes.txt'

 "test file" is the smallest encrypted member. It is used as the
 verification target, so the smallest file gives the fastest loop.

 If a password is found, it is printed together with the attempt count
 and elapsed time. If --extract DIR was given, the archive is
 extracted into DIR.


------------------------------------------------------------------------
 7. MODES
------------------------------------------------------------------------

 dict
     Dictionary attack. Reads one password per line from --wordlist.

     Only ONE line terminator is stripped per line. Leading and
     trailing spaces inside the password are preserved, so
     " hunter2 " is tested as-is. Empty lines are skipped.

 brute
     Brute force over --charset, lengths --min-len..--max-len.

     Default charset is "0123456789". Example cost for 6 digits:
         10 + 100 + ... + 1,000,000 = 1,111,110 attempts

 mask
     Hashcat-style mask. Build the mask from --mask.

     Mask tokens:
         ?d   digits               0123456789
         ?l   lowercase            a-z
         ?u   uppercase            A-Z
         ?s   symbols              space ! " # $ % ... ~
         ?a   all printable        digits + lower + upper + symbols

     Anything else is a literal character. Example:
         --mask "?u?l?l?l?d?d?d?d"
     tries every 4-letter word starting with an uppercase letter
     followed by 4 digits.


------------------------------------------------------------------------
 8. OPTIONS
------------------------------------------------------------------------

 --mode {dict,brute,mask}
     Candidate source. Default: dict.

 --wordlist PATH
     Dictionary file for --mode dict.
     Default: /usr/share/wordlists/rockyou.txt

 --charset STRING
     Character set for --mode brute. Default: 0123456789

 --min-len N
     Minimum length for --mode brute. Default: 1

 --max-len N
     Maximum length for --mode brute. Default: 6

 --mask MASK
     Mask string for --mode mask. Default: ?d?d?d?d?d?d

 --encoding NAME
     Encoding used to turn the password string into bytes before
     checking. Default: utf-8

     IMPORTANT: use the right encoding. Legacy Windows zips usually
     store passwords as cp437 / cp1252 / latin-1, NOT utf-8. If you
     know a password is correct but zipcrack reports "not found",
     try --encoding cp437 (or cp1252, latin-1).

 --workers N
     Number of worker processes. Default: os.cpu_count().
     Use --workers 1 to force the single-process path.

 --chunk N
     Candidate chunk size handed to each worker. Default: 1000.
     Larger chunks = less IPC overhead, coarser cancellation on hit.

 --skip N
     Skip the first N candidates. Used to resume an interrupted
     run. Note that for --mode dict this is a line count, and for
     --mode brute / mask it is a position in the generated stream.

 --extract DIR
     If a password is found, extract the archive into DIR.

 -h, --help
     Show help.


------------------------------------------------------------------------
 9. EXAMPLES
------------------------------------------------------------------------

 Dictionary attack with the default rockyou path:

     ./zipcrack.py test.zip

 Same, but with an explicit wordlist and 8 workers:

     ./zipcrack.py test.zip --mode dict \
         --wordlist ./passwords.txt --workers 8

 Brute force 4-digit PIN:

     ./zipcrack.py test.zip --mode brute --max-len 4

 Brute force alphanumeric up to length 5:

     ./zipcrack.py test.zip --mode brute \
         --charset "abc123" --min-len 3 --max-len 5

 Mask attack, "PasswordNNNN" pattern:

     ./zipcrack.py test.zip --mode mask --mask "?u?l?l?l?l?l?l?l?d?d?d?d"

 Old Windows zip, password with accented chars:

     ./zipcrack.py test.zip --mode dict \
         --wordlist words.txt --encoding cp437

 Extract the archive on success:

     ./zipcrack.py test.zip --mode dict --extract ./out

 Resume a dictionary run from line 500,000:

     ./zipcrack.py test.zip --mode dict --skip 500000


------------------------------------------------------------------------
 10. EXIT CODES
------------------------------------------------------------------------

   0   password found (and extracted, if --extract was given)
   1   no password found in the candidate space
   2   error (bad archive, missing wordlist, AES without pyzipper, ...)


------------------------------------------------------------------------
 11. PERFORMANCE
------------------------------------------------------------------------

 Ballpark, single modern CPU core, pure Python:

   ZipCrypto fast check   100,000 - 300,000 attempts/sec
   AES via pyzipper.read    2,000 -   5,000 attempts/sec

 With --workers 8 on ZipCrypto, expect roughly 4-6x over single core.
 Python per-attempt overhead, not disk or CPU, is the limiter.

 Why ZipCrypto is so much faster: zipcrack.py does not decompress the
 archive on every candidate. It decrypts the 12-byte ZipCrypto
 encryption header with the candidate and checks one known byte
 (the high byte of the CRC-32 or of the DOS time). This is around
 100-1000x faster than calling zipfile.read() per attempt.

 AES is slower because WinZip AES uses PBKDF2-HMAC-SHA1 with 1000
 iterations per candidate. That cost is unavoidable without moving
 to a GPU (see section 14).


------------------------------------------------------------------------
 12. HOW IT WORKS
------------------------------------------------------------------------

 ZipCrypto
     Keys are initialized to 0x12345678, 0x23456789, 0x34567890 and
     updated once per password byte. The archive stores a 12-byte
     encryption header, encrypted with those keys. Byte 11 of the
     decrypted header must equal:

         (crc32 >> 24) & 0xFF     normally
         (dos_time >> 8) & 0xFF   if general-purpose flag bit 3 is set
                                  (streaming zip; skip the fast path)

     A 1-byte match has a 1/256 false-positive rate, so a hit is
     confirmed with one real decompression of the smallest member
     before it is reported as "found".

 WinZip AES (AE-1 / AE-2)
     Layout after the local header:

         salt (8 / 12 / 16 bytes) || pw_verify (2 bytes) || ciphertext

     Derive keys with PBKDF2-HMAC-SHA1(password, salt, 1000,
     2*keylen+2). The last 2 bytes are pw_verify. A 2-byte match has
     a ~1/65536 false-positive rate, and pyzipper's read already
     verifies the HMAC on the ciphertext, so no extra confirmation
     is needed. zipcrack.py hands AES candidates to pyzipper for
     verification and extraction.

 Plain archives
     Detected by inspecting the encryption flag in the central
     directory. zipcrack.py exits with code 2 rather than
     "cracking" something that has no password.


------------------------------------------------------------------------
 13. TROUBLESHOOTING
------------------------------------------------------------------------

 "error: archive is not encrypted"
     zipinfo -v confirms. There is no password to crack. Note that
     the original v1 script would have silently reported the first
     candidate as "found" here.

 "error: AES archive: pip install pyzipper"
     Run: pip install pyzipper

 "not found" but you are certain the password is in the wordlist
     Try --encoding cp437, cp1252, or latin-1. Old Windows tools do
     not use utf-8. This is the most common false negative.

 "not found" on a huge wordlist
     Check for a trailing blank line in the wordlist (skipped) and
     for carriage returns. zipcrack.py strips one "\n" and one "\r"
     per line, but not whitespace inside the password.

 Slow on AES archives
     Expected. PBKDF2 with 1000 iterations per candidate is
     expensive in Python. Use hashcat -m 13600 (see section 14).

 Hangs / no progress line
     Progress is printed every 2000 attempts (dict/mask) or every
     chunk completion (parallel). A very small candidate space may
     finish before the first progress line.

 Interrupted run
     Resume with --skip N, where N is the attempt count the run had
     reached. For dictionary runs this is a line count, so it is
     reliable. For brute / mask it is a position in the stream, so
     use the same charset/length/mask when resuming.


------------------------------------------------------------------------
 14. LIMITATIONS
------------------------------------------------------------------------

   * No rules engine. --mask covers fixed positions; hashcat rules
     (append digits, leetspeak, capitalization, etc.) are not
     implemented. A tiny --rule option is a natural next step.

   * No GPU. ZipCrypto at ~200k/s/core is fine for short PINs and
     dictionary hits, not for wide keyspaces.

   * AES is slow. For anything beyond a small wordlist on AES,
     export the hash and use hashcat -m 13600.

   * No persistent resume file. --skip N is a manual resume hook,
     not an automatic one.

   * No known-plaintext attack. bkcrack (ZipCrypto) can recover
     keys from ~12 bytes of known plaintext with zero guessing.
     That is a different attack class and outside this tool's scope.

   * No 7z, RAR, or other archive formats. Only ZIP.

 When to reach for a real tool:

     hashcat -m 17200 hash.txt wordlist.txt     ZipCrypto
     hashcat -m 13600 hash.txt wordlist.txt     WinZip AES
     zip2john / 7z2john / rar2john               hash extraction
     bkcrack                                     known-plaintext (ZipCrypto)

 As a rule of thumb: use zipcrack.py to learn, to recover your own
 PIN-locked zips, or to verify a known password. Use hashcat when
 the candidate space is large.


------------------------------------------------------------------------
 15. LEGAL / ETHICAL
------------------------------------------------------------------------

 Use zipcrack.py only on archives you own or have explicit written
 permission to test. Examples of acceptable use:

   * recovering the password on your own backup
   * CTF challenges
   * authorized security assessments

 Running it against an archive you do not control may be illegal in
 your jurisdiction. The author accepts no liability for misuse.

========================================================================
</plain>