# Python tools used by CI

Each `.txt` pins every package and its hashes, and CI installs it with `pip --require-hashes`. Edit the `.in` file, then regenerate:

```sh
cd build/requirements
uv pip compile NAME.in --generate-hashes --python-version 3.12 --python-platform linux -o NAME.txt
```
