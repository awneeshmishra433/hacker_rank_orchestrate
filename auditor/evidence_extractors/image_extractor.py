from typing import List, Dict, Any


class ImageEvidenceExtractor:
    """
    Placeholder for screenshot evidence extraction.

    OCR is not configured in this repository, so image files are intentionally
    not guessed from activity timestamps or filenames. Returns an empty list.
    """

    @staticmethod
    def extract_records_from_image(
        file_path: str,
        file_id: str,
        origin: str,
        captured_at: str,
        activities: List[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        return []
