CREATE DATABASE IF NOT EXISTS sentinel;
USE sentinel;

CREATE TABLE IF NOT EXISTS uploads (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  filename VARCHAR(255) NOT NULL,
  uploaded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  total_entries INT NOT NULL,
  invalid_lines INT NOT NULL,
  threshold_count INT NOT NULL,
  window_seconds INT NOT NULL
);

CREATE TABLE IF NOT EXISTS log_entries (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  upload_id BIGINT NOT NULL,
  logged_at DATETIME NOT NULL,
  ip VARCHAR(45) NOT NULL,
  username VARCHAR(100) NOT NULL,
  status ENUM('SUCCESS','FAILED') NOT NULL,
  FOREIGN KEY (upload_id) REFERENCES uploads(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_events (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  upload_id BIGINT NOT NULL,
  ip VARCHAR(45) NOT NULL,
  username VARCHAR(100) NOT NULL,
  failed_attempts INT NOT NULL,
  time_window INT NOT NULL,
  risk ENUM('HIGH','CRITICAL') NOT NULL,
  status ENUM('OPEN','RESOLVED') NOT NULL DEFAULT 'OPEN',
  FOREIGN KEY (upload_id) REFERENCES uploads(id) ON DELETE CASCADE
);

DROP PROCEDURE IF EXISTS top_attacking_ips;
DELIMITER $$
CREATE PROCEDURE top_attacking_ips(IN max_rows INT)
BEGIN
  SELECT ip, COUNT(*) AS incidents, SUM(failed_attempts) AS failures
  FROM security_events
  GROUP BY ip
  ORDER BY failures DESC
  LIMIT max_rows;
END$$
DELIMITER ;
