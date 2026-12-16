-- =============================================================================
-- ElecManual RAG V2.2 Incremental Migration: OCR Fallback & Offline VLM Captions
-- Idempotent migration (preserves V1 child_chunks.chunk_type untouched).
-- =============================================================================

-- 1. Add orthogonal provenance column `source_modality` for anti-hallucination isolation
ALTER TABLE child_chunks
    ADD COLUMN IF NOT EXISTS source_modality TEXT NOT NULL DEFAULT 'native';

ALTER TABLE child_chunks
    ADD COLUMN IF NOT EXISTS ocr_confidence DOUBLE PRECISION;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'child_chunks_source_modality_check'
    ) THEN
        ALTER TABLE child_chunks
            ADD CONSTRAINT child_chunks_source_modality_check
            CHECK (source_modality IN ('native', 'ocr_high_conf', 'ocr_low_conf', 'diagram_caption'));
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_child_chunks_source_modality
    ON child_chunks (doc_id, source_modality);

-- 2. Offline VLM diagram captions (supports resumable cold-load batching on 6 GB VRAM)
CREATE TABLE IF NOT EXISTS diagram_captions (
    caption_id       TEXT PRIMARY KEY,
    doc_id           TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    pdf_page_index   INTEGER NOT NULL,
    diagram_index    INTEGER NOT NULL DEFAULT 0,
    bbox_json        JSONB NOT NULL DEFAULT '[]'::JSONB,
    caption_text     TEXT NOT NULL,
    vlm_model        TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'ready'
                     CHECK (status IN ('ready', 'indexed', 'failed')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (doc_id, pdf_page_index, diagram_index)
);

CREATE INDEX IF NOT EXISTS idx_diagram_captions_doc
    ON diagram_captions (doc_id, pdf_page_index);
