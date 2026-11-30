"""M30 — Document / image / QR intelligence limits.

Hard resource bounds applied before any parser touches untrusted bytes.
Every limit violation produces an explicit error or ``partial`` status —
never silent truncation presented as complete.
"""

# Transport / input
MAX_DOC_BYTES = 10 * 1024 * 1024          # 10 MB raw file
MAX_DOCS_PER_REQUEST = 1                  # single file per call (v1)

# Images
MAX_IMAGE_DIMENSION = 6000                # px per side
MAX_IMAGE_PIXELS = 40_000_000             # total px (~40 MP)
MAX_IMAGE_FRAMES = 1                      # animated formats: first frame only
MAX_OCR_IMAGES = 1                        # OCR attempts per image input
MAX_OCR_PDF_PAGES = 10                    # scanned-PDF OCR page cap
OCR_MIN_MEAN_SCORE = 0.30                 # below → flagged low-confidence

# PDF
MAX_PDF_PAGES = 50
MAX_PDF_TEXT_CHARS = 200_000              # extracted text retained
MAX_PDF_LINKS = 200
MAX_PDF_OCR_DPI = 150

# Office documents
MAX_DOCX_PARAS = 5000
MAX_DOCX_TABLES = 100
MAX_XLSX_CELLS = 50_000
MAX_XLSX_SHEETS = 50

# ZIP-based formats (DOCX/XLSX are ZIP containers)
MAX_ZIP_MEMBERS = 5000
MAX_ZIP_MEMBER_BYTES = 200 * 1024 * 1024  # 200 MB uncompressed per member
MAX_ZIP_TOTAL_UNCOMPRESSED = 500 * 1024 * 1024  # 500 MB aggregate
MAX_ZIP_COMPRESSION_RATIO = 200           # uncompressed/compressed

# HTML attachments
MAX_HTML_BYTES = 2 * 1024 * 1024          # analysed body cap
MAX_HTML_LINKS = 200

# Extracted entities
MAX_URLS_REPORTED = 50
MAX_EMAILS_REPORTED = 50
MAX_ENTITIES_REPORTED = 100

# Processing time
MAX_PROCESS_SECONDS = 30.0

# OCR engine
OCR_ENGINE_NAME = "rapidocr"
