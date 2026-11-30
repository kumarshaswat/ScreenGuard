"""Shared data formats. Agree as a group before changing anything here."""
from typing import Literal, TypedDict

Label = Literal["sensitive", "potentially_sensitive", "safe"]
Source = Literal["regex", "ner", "classifier"]
Box = list[int]  # [x1, y1, x2, y2] in original image pixels, origin at top left


class OCRItem(TypedDict):
    id: int
    text: str
    box: Box
    confidence: float  # 0 to 1


class Detection(TypedDict):
    ocr_id: int  # which OCRItem this was found in
    start: int  # text[start:end] is the detected part
    end: int
    category: str  # "email", "api_key", "name", ...
    label: Label
    score: float  # 0 to 1
    source: Source


class Finding(TypedDict):
    """Merged result: what the app shows and redacts."""
    id: int
    text: str
    box: Box
    category: str
    label: Label
    score: float
    sources: list[Source]
