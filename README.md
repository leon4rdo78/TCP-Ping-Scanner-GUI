# TCP-Ping-Scanner-GUI
TCP Ping Scanner is a desktop GUI tool built with Python and Tkinter for testing large lists of IPv4 addresses and CIDR ranges against multiple TCP ports.

It is designed for long scans on large files and lower-end systems, with a focus on reliability, resumability, and reduced memory usage.

Features
scans plain IPv4 addresses and CIDR ranges from a text file
supports multiple ports in one scan
multi-threaded TCP connectivity testing
shows live results in the GUI
writes successful results to text files in real time
supports Pause, Resume, and Stop
automatically saves scan progress when paused
can resume a paused scan even after closing and reopening the program
uses a temporary on-disk cache for expanded CIDR targets instead of keeping everything in RAM
avoids building the full IP × port task list in memory at startup
Why this version is useful

Many simple scanners load all targets into memory, expand every subnet immediately, and save results only after the full scan ends. That approach can freeze, slow down, or crash on big input files.

This scanner is built differently:

CIDR ranges are expanded into a temporary cache file on disk
tasks are fed into a bounded queue instead of being created all at once
successful results are written to output files immediately
scan state is checkpointed so work is not lost when pausing or closing the application
Input format

The program accepts a text file containing:

one IPv4 address per line, for example:
1.1.1.1
or one CIDR range per line, for example:
1.1.1.0/24

Lines starting with # are ignored.

Output files

During the scan, the program creates and updates:

working_ips.txt
unique IPs that had at least one successful TCP connection
working_ips_ports.txt
successful ip:port pairs
scan_state.json
saved scan progress for pause/resume across sessions

It also uses a temporary cache file for expanded targets, which is removed automatically when the scan finishes normally.

Resume behavior

When you press Pause, the program saves the scan state to disk.

You can then:

close the application
reopen it later
click Resume Saved to continue from the saved position

Note:

the scan progress resumes
the GUI result table starts fresh after reopening
output text files continue correctly in append mode
Requirements
Python 3.10+ recommended
standard library only
no external Python packages required
Typical use case

This tool is useful when you want to:

scan large imported IP lists
test multiple common ports quickly
avoid RAM spikes from large subnet expansion
keep partial progress on long scans
produce result files while the scan is still running

This README was written by CHATGPT.
