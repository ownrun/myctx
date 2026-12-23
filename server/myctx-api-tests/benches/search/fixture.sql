-- Bulk load one bounded block at a time. Use the normal owner triggers
-- for ACLs and the live file checksums for extracted text.
RESET ROLE;
CREATE TEMP TABLE batch ON COMMIT DROP AS
SELECT *,lpad(to_hex(n),32,'0')::uuid AS id,
       (chunks-1)*1440+800+(n*53)%750 AS chars
FROM jsonb_to_recordset(current_setting('bench.layout')::jsonb)
     AS d(n int,slot int,terms text,files int,chunks int,page_chunks int,archived bool,other_owner bool);
GRANT SELECT ON batch TO myctx_vault;
SET LOCAL ROLE myctx_vault;
INSERT INTO context.circles(name,auto_co_own)
SELECT 'expedition',false WHERE EXISTS (SELECT FROM batch WHERE n=1);
INSERT INTO context.circle_members(circle,user_id,role)
SELECT 'expedition',current_setting('bench.reader')::uuid,'read' WHERE EXISTS (SELECT FROM batch WHERE n=1);
INSERT INTO context.documents(id,space,title,body,tags,archived_at,created_at,updated_at)
SELECT id,CASE WHEN slot<=100 THEN 'expedition' ELSE context.acting_user() END,'Field journal '||n,
       left(terms||' '||repeat(CASE WHEN slot%2=0 THEN 'project notes on the next survey. '
             ELSE 'project notes. Отчет о полевых работах. ' END,chars/30+1),chars),
       ARRAY['survey','group'||n%9],CASE WHEN archived THEN DATE '2025-02-01' END,
       DATE '2025-01-01',TIMESTAMPTZ '2025-01-01 00:00:00+00'+n*interval '1 second'
FROM batch WHERE NOT other_owner;

INSERT INTO context.document_members(document_id,user_id,role)
SELECT id,current_setting('bench.reader')::uuid,'read' FROM batch WHERE slot BETWEEN 6 AND 80;

INSERT INTO vault.files(id,document_id,filename,description,mime_type,data)
SELECT md5(n||':'||j)::uuid,id,
       CASE WHEN n=6 AND j=1 THEN 'lunarledger.pdf' ELSE 'survey-'||n||'-'||j||'.pdf' END,
       'Field report for survey '||n||', supporting material '||j,'application/pdf','sample'
FROM batch CROSS JOIN LATERAL generate_series(1,files) j;

SELECT set_config('myctx.user_id',current_setting('bench.other'),true);
INSERT INTO context.documents(id,space,title,body,tags)
SELECT id,context.acting_user(),'Archive journal '||n,
       left(repeat('project notes from another expedition. ',chars/30+1),chars),ARRAY['expedition']
FROM batch WHERE other_owner;

RESET ROLE;
CREATE TEMP TABLE pages ON COMMIT DROP AS
SELECT b.id,b.n,f.id file_id,f.filename,f.checksum,
       CASE WHEN b.n=1 AND j=1 THEN ' moonquartz' ELSE '' END
       || CASE WHEN b.slot<=5 THEN ' repo findings for review' ELSE '' END AS suffix,
       CASE WHEN j=1 THEN b.page_chunks ELSE 10 END AS chunks
FROM batch b CROSS JOIN LATERAL generate_series(1,CASE WHEN slot<=14 THEN 3 ELSE 1 END) j
JOIN vault.files f ON f.id=md5(b.n||':'||j)::uuid
WHERE b.page_chunks>0;
INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
SELECT file_id,checksum,current_setting('bench.extractor')::int,1,
       left(repeat('Expedition log for survey '||n||'. ',chunks*60),(chunks-1)*1440+800-length(suffix))
       || suffix
FROM pages;
