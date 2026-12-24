ALTER POLICY rls_circles_scope_update ON context.circles
    USING (context.has_scope('context:write')) WITH CHECK (context.has_scope('context:write'));
