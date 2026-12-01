# SentinelSecure - File Analyzer

A web-based file and URL threat scanner powered by the [VirusTotal API](https://www.virustotal.com/gui/home/upload). Users can upload files or submit URLs to inspect multi-engine security scan reports and visual summaries.

## Project Structure

```text
file-analyzer/
├── index.html                   # Home page
├── README.md                    # Project overview
├── assets/
│   └── images/                  # Favicon and static images
├── css/
│   ├── style.css                # Main layout, theme, and input styles
│   └── scanning.css             # Scan results, chart, loader, and error styles
├── js/
│   ├── index.js                 # Home page Light/Dark mode toggle
│   ├── report-utils.js          # Shared chart, icon, loader, and error helpers
│   ├── file-checker.js          # File hashing & VirusTotal file scan logic
│   └── url-checker.js           # VirusTotal URL submission & scan logic
└── pages/
    ├── file-checker.html        # File Checker page
    ├── url-checker.html         # URL Checker page
    ├── terms-of-service.html    # Terms of Service page
    └── output.html              # Output layout template
```

## Getting Started

Open `index.html` in your browser (or serve the folder with a static server such as VS Code Live Server) after cloning the repository.
