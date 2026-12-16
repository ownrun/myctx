-- Only derived data is discarded. Originals remain available for reindexing.
DROP TRIGGER clear_file_pages ON vault.files;
DROP FUNCTION vault.clear_file_pages();
DROP TABLE vault.file_pages;
