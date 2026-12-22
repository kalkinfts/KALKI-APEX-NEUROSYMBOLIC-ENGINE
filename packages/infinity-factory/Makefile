.PHONY: install test typecheck policy-check
install:
	npm ci
test:
	npm test
typecheck:
	npm run typecheck
policy-check:
	opa test policy/ -v
