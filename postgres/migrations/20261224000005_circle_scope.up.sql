-- Archiving, restoring and auto_co_own change who can open the linked documents,
-- so updating a circle needs sharing:write. A limited agent never has that scope.
ALTER POLICY rls_circles_scope_update ON context.circles
    USING (context.has_scope('sharing:write')) WITH CHECK (context.has_scope('sharing:write'));
