.PHONY: validate deploy run report clean test

validate:
	python3 -m srv6observe.validate behaviors

deploy:
	sudo containerlab deploy -t lab.clab.yml

run: validate
	sudo python3 -m srv6observe.run_experiment --all

report:
	@echo "Reports are written under results/ by the run target."

clean:
	sudo containerlab destroy -t lab.clab.yml --cleanup || true

test:
	python3 -m unittest discover -s tests -p 'test_*.py'
