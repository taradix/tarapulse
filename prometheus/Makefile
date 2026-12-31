include ../docker.mk

PROMTOOL = $(VALIDATE) -v $(CURDIR):/etc/prometheus:ro --entrypoint promtool $(call IMAGE,prometheus)

check:
	@echo "==> Validating Prometheus config and testing rules..."
	@$(PROMTOOL) check config /etc/prometheus/prometheus.yml
	@$(PROMTOOL) test rules /etc/prometheus/tests/projects.yml /etc/prometheus/tests/infra.yml /etc/prometheus/tests/security.yml /etc/prometheus/tests/pull_requests.yml /etc/prometheus/tests/workflow_runs.yml
