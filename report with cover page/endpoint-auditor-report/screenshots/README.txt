All 12 screenshots below are included. Replace them using these exact names:

01-fleet-overview.png       Desktop overview and KPI cards
02-endpoints.png            Endpoint inventory cards
03-application-control.png  Reference policy table and disclaimer
04-vulnerabilities.png      Live matching table and filters
05-finding-evidence.png     Open vulnerability evidence inspector
06-patch-proposals.png      Proposal cards and scheduling disclaimer
07-baseline-audit.png       Reference baseline and checklist
08-reports-export.png       Reports view and download buttons
09-import-dataset.png       Import dialog
10-import-validation.png    Visible invalid-input error
11-mobile-view.png          Responsive workspace at 390 px width
12-engine-status.png        Engine status dialog

No source edits are necessary if these PNG filenames are used.
For JPG/PDF images, change the extension in the corresponding main.tex command.
Each missing file remains a labeled placeholder.

These are actual Chrome UI captures, with desktop viewport 1440x1100 and mobile
viewport 390x844. See capture-manifest.json for provenance. The invalid-import
capture was produced using a deliberately invalid copy of the input bundle.

Launch from endpoint-auditor/ using .\start-ui.ps1, then visit
http://127.0.0.1:8765. Use the synthetic reference dataset for public screenshots.
Retain dataset-source labels, audit date and implementation-status notices.
