-- Same parent cannot have two child departments with the same name.
-- COALESCE treats root nodes (parent_id NULL) as one sibling group.
CREATE UNIQUE INDEX uk_org_unit_parent_name
    ON org_unit (COALESCE(parent_id, 0), name);
