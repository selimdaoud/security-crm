'Offline product selection and browser print-to-PDF for cohort reports.'

from .reporting.assets import asset_text

PDF_STYLE = asset_text('static/cohort-pdf.css')
PDF_DIALOG = asset_text('templates/cohort-pdf-dialog.html')
PDF_SCRIPT = asset_text('static/cohort-pdf.js')
