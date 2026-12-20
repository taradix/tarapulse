include ../docker.mk

check:
	@echo "==> Validating Prometheus config and testing rules..."
	@$(VALIDATE) -v $(CURDIR):/etc/prometheus:ro --entrypoint promtool $(call IMAGE,prometheus) \
		check config /etc/prometheus/prometheus.yml
	@$(VALIDATE) -v $(CURDIR):/etc/prometheus:ro --entrypoint promtool $(call IMAGE,prometheus) \
		test rules /etc/prometheus/tests/projects.yml
