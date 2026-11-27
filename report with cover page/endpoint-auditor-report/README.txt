ENDPOINT COMPLIANCE AUDITOR - LATEX PROJECT REPORT

Open main.tex in Overleaf (pdfLaTeX) or compile twice locally:
  pdflatex -interaction=nonstopmode -halt-on-error main.tex
  pdflatex -interaction=nonstopmode -halt-on-error main.tex

Upload the WHOLE folder, including cover.pdf and screenshots/.
The report needs no bibliography download or external image resource.
All 12 actual UI screenshots are now bundled and inserted automatically.
The source retains fallback placeholders if an image is later removed.
To replace an image, use the same filename listed in screenshots/README.txt.
Contents, figure/table lists and cross-references update automatically.

COVER NOTE
The supplied PDF has four pages. Only page 1 is used as the cover.
Pages 2-4 are old ToxiFeed contents/introduction and are excluded.
The supplied cover itself names ToxiFeed, an NLP course and November 2025.
It is retained exactly as supplied. Replace cover.pdf with the correct cover
before submission if those details do not apply to this project.

REPORT CONTENT
Abstract; abbreviations; introduction; system analysis; requirements;
architecture; models; methodology; version/range algorithms; implementation;
operation; seven UI views; 12 actual UI screenshots; tests and results;
limitations; conclusion; future scheduler design; reproduction appendices;
references to the inspected repository artifacts.

SCREENSHOT CAPTURE
Captured in Google Chrome through Playwright from a temporary local instance of
the same project at http://127.0.0.1:8765 with the reference dataset.
Desktop: 1440x1100. Mobile: 390x844. No unexpected JavaScript page errors.
See screenshots/capture-manifest.json for exact capture details.
The malformed-import example uses a deliberately invalid copy of the fixture.
Source files and the reference dataset were not modified.

ACCURACY
Working matching/proposals are distinguished from reference policy/baseline data
and future scheduling work. The 49-test unit/HTTP suite was rerun successfully
during report preparation. The 24 Chromium checks are documented prior evidence.
The Phase 2 mandatory Hypothesis gate remains recorded as blocked.

BUILD CHECK
No TeX compiler was available on this workstation. The source was checked for
balanced groups/environments, references and image dependencies, but a compiled
PDF layout has not been verified. Compile in Overleaf and review after adding
screenshots; image dimensions can change page breaks.
