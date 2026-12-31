include ../docker.mk

AMTOOL = $(VALIDATE) -v $(CURDIR)/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro --entrypoint amtool $(call IMAGE,alertmanager)

check:
	@echo "==> Validating Alertmanager config..."
	@$(AMTOOL) check-config /etc/alertmanager/alertmanager.yml
	@echo "==> Testing Alertmanager routes..."
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=page severity=page
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=warn severity=warn
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=security alertname=SecurityAlertOpen severity=security
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=review alertname=PullRequestOpen severity=review
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=review alertname=WorkflowFailing severity=review
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=null alertname=Watchdog severity=none
	@$(AMTOOL) config routes test --config.file=/etc/alertmanager/alertmanager.yml --verify.receivers=warn alertname=ProjectAlert severity=warn
