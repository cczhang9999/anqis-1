-- Apply the assignment_notices DDL from UAT (SHOW CREATE TABLE assignment_notices)
-- before starting the Vault-backed deployment.

CREATE TABLE IF NOT EXISTS department_fallback_config (
    id BIGINT UNSIGNED NOT NULL,
    robot_id BIGINT NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Set row id=1 through the department fallback API or insert it with the approved
-- robot_id before rollout. The former Redis key is not read as configuration.

-- On a deployed system with the new host matching active, count orphaned alerts
-- before running the UPDATE. Execute these statements as a separate release step.
-- SELECT COUNT(*) FROM security_alerts AS a
-- JOIN devices AS d ON d.id = a.device_id
-- WHERE d.deleted_at IS NOT NULL;
--
-- UPDATE security_alerts AS a
-- JOIN devices AS d ON d.id = a.device_id
-- SET a.device_id = 0
-- WHERE d.deleted_at IS NOT NULL;
