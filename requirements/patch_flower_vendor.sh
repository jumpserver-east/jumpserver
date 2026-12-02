#!/bin/sh

set -eu

vendor_dir=requirements/flower-vendor
jquery_js=jquery-3.8.0.min.js
bootstrap_version=5.3.9

flower_dir=$(python -c 'import pathlib, flower; print(pathlib.Path(flower.__file__).parent)')
js_dir="${flower_dir}/static/js"
css_dir="${flower_dir}/static/css"
base_template="${flower_dir}/templates/base.html"

install -m 0644 "${vendor_dir}/${jquery_js}" "${js_dir}/"
install -m 0644 "${vendor_dir}/bootstrap-${bootstrap_version}.bundle.min.js" "${js_dir}/bootstrap.bundle.min.js"
install -m 0644 "${vendor_dir}/bootstrap-${bootstrap_version}.min.css" "${css_dir}/bootstrap.min.css"

sed -i.bak "s@js/jquery-3.6.4.min.js@js/${jquery_js}@" "${base_template}"

rm -f \
  "${js_dir}/jquery-3.6.4.min.js" \
  "${js_dir}/jquery-3.6.4.min.map" \
  "${js_dir}/bootstrap.bundle.min.js.map" \
  "${css_dir}/bootstrap.min.css.map" \
  "${base_template}.bak"

grep -q "js/${jquery_js}" "${base_template}"
! grep -q "jquery-3.6.4" "${base_template}"
grep -q "Bootstrap v${bootstrap_version}" "${js_dir}/bootstrap.bundle.min.js"
grep -q "Bootstrap  *v${bootstrap_version}" "${css_dir}/bootstrap.min.css"
