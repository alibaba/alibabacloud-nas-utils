#
# Copyright 2017-2018 amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

PACKAGE_NAME = aliyun-alinas-utils
PACKAGE_VERSION = $(shell grep -E 'Version|Release' dist/aliyun-alinas-utils.spec | awk -F':|%' '{ print $$2 }' | tr '\n' ' ' | awk '{ print $$1 "-" $$2 }')
BUILD_ID = $(shell git log -1 --format=%ci | awk '{print $$1$$2}' | tr -d '\-:').$(shell git rev-parse --short=6 HEAD)$(if $(BUILD_UNIQUE_ID),.$(BUILD_UNIQUE_ID))
SOURCE_TARBALL = $(PACKAGE_NAME).tar.gz
SPECFILE = $(PACKAGE_NAME).spec
BUILD_DIR = build/rpmbuild
export PYTHONPATH := $(shell pwd)/src

.PHONY: all
all: rpm deb tar

.PHONY: all-arm
all-arm: rpm-arm deb tar

.PHONY: clean
clean:
	rm -rf build/*
	rm -rf $(BUILD_DIR)
	rm -rf $(PACKAGE_NAME)
	rm -f $(SOURCE_TARBALL)
	rm -f $(SPECFILE)

.PHONY: id-gen
id-gen:
	g++ -std=c++11 -O2 src/alinas/nas_agent/identifier-generator.c -o src/alinas/nas_agent/identifier-generator
	strip src/alinas/nas_agent/identifier-generator

# ARMS agent bundle is fetched at build time instead of being committed to git.
ARMS_AGENT_URL ?= https://arms-apm-cn-hangzhou.oss-cn-hangzhou.aliyuncs.com/aliyun-python-agent/nas-watchdog/aliyun-python-agent.tar.gz
# Modern pip run from its wheel where system pip is too old (pip <19.3 rejects
# manylinux2014 and compiles aiohttp from source). 21.3.1 is the last pip for
# Python 3.6; pure Python. Served from the Aliyun mirror (byte-identical to
# pythonhosted, sha256 pinned below, ~5x faster domestically).
ARMS_PIP_WHEEL_URL ?= https://mirrors.aliyun.com/pypi/packages/a4/6d/6463d49a933f547439d6b5b98b46af8742cc03ae83543e4d7688c2420f8b/pip-21.3.1-py3-none-any.whl
ARMS_PIP_WHEEL_SHA256 = deaf32dcd9ab821e359cd8330786bcd077604b5c5730c0b096eda46f95c24a2d

.PHONY: arms-agent
arms-agent:
	rm -rf dist/arms-agent
	mkdir -p dist/arms-agent
	curl -fsSL --retry 3 -o dist/arms-agent.tar.gz "$(ARMS_AGENT_URL)"
	tar -xzf dist/arms-agent.tar.gz -C dist/arms-agent
	rm -f dist/arms-agent.tar.gz
	# Dep wheels are NOT bundled. The per-version resolved URL manifests (urls/py<ver>.txt)
	# are VENDORED (frozen) in scripts/arms/urls/ and copied in below, so %post fetches each
	# dep with no online index resolution (falls back to online when a manifest is absent).
	# Bundled modern pip in its own subdir so the SDK glob (./*.whl in %post) skips it
	mkdir -p dist/arms-agent/pip
	curl -fsSL --retry 3 -o dist/arms-agent/pip/pip-21.3.1-py3-none-any.whl "$(ARMS_PIP_WHEEL_URL)"
	echo "$(ARMS_PIP_WHEEL_SHA256)  dist/arms-agent/pip/pip-21.3.1-py3-none-any.whl" | sha256sum -c -
	# Prebuilt universal wheels for the sdist-only pkgs (crcmod/jsonpath/idna-ssl):
	# vendored in scripts/arms/prebuilt/ (py3-none-any, pure Python, sha256-pinned) and
	# copied here -- NOT compiled at build time, so the build needs no python3.6.
	# Refresh them via scripts/arms/rebuild_prebuilt.sh when a version must change.
	( cd scripts/arms/prebuilt && sha256sum -c SHA256SUMS )
	mkdir -p dist/arms-agent/prebuilt
	cp scripts/arms/prebuilt/*.whl dist/arms-agent/prebuilt/
	# Per-version URL manifests are VENDORED (frozen) in scripts/arms/urls/ (sha256-pinned):
	# the build just verifies + copies them, so it needs NO uv / python3.6 / online resolution
	# (CI-safe -- a build env with no python>=3.8 still ships all manifests). Refresh them via
	# scripts/arms/gen_arms_urls.sh (maintenance-only; needs uv + python3.6) when the SDK dep
	# tree changes, then review 'git diff scripts/arms/urls' + commit.
	( cd scripts/arms/urls && sha256sum -c SHA256SUMS )
	mkdir -p dist/arms-agent/urls
	cp scripts/arms/urls/*.txt dist/arms-agent/urls/

.PHONY: tarball
tarball: clean arms-agent
	mkdir -p $(PACKAGE_NAME)

	mkdir -p $(PACKAGE_NAME)/dist
	mkdir -p $(PACKAGE_NAME)/dist/cpfs
	mkdir -p $(PACKAGE_NAME)/dist/alinas
	cp -p dist/alinas/aliyun-alinas-mount-watchdog.conf $(PACKAGE_NAME)/dist/alinas
	cp -p dist/alinas/aliyun-alinas-mount-watchdog.service $(PACKAGE_NAME)/dist/alinas
	cp -p dist/cpfs/aliyun-cpfs-mount-watchdog.conf $(PACKAGE_NAME)/dist/cpfs
	cp -p dist/cpfs/aliyun-cpfs-mount-watchdog.service $(PACKAGE_NAME)/dist/cpfs
	cp -p dist/cpfs/cpfs-utils.conf $(PACKAGE_NAME)/dist/cpfs
	cp -p dist/alinas/alinas-utils.conf $(PACKAGE_NAME)/dist/alinas
	cp -p dist/alinas/aliyun-alinas-efc-minimum-supported-kernel-versions.json $(PACKAGE_NAME)/dist/alinas
	cp -p dist/alinas/apsara_log_conf.json $(PACKAGE_NAME)/dist/alinas
	cp -p dist/alinas/alinas-keygen $(PACKAGE_NAME)/dist/alinas

	cp -p dist/alinas-utils.crt $(PACKAGE_NAME)/dist
	cp -p dist/system-efc.slice $(PACKAGE_NAME)/dist

	mkdir -p $(PACKAGE_NAME)/src
	mkdir -p $(PACKAGE_NAME)/src/cpfs
	mkdir -p $(PACKAGE_NAME)/src/alinas
	cp -rp src/cpfs/mount_cpfs $(PACKAGE_NAME)/src/cpfs
	cp -rp src/cpfs/watchdog $(PACKAGE_NAME)/src/cpfs
	cp -rp src/cpfs/cpfs_nfs_tool $(PACKAGE_NAME)/src/cpfs
	cp -rp src/cpfs/cpfs_nfs_common $(PACKAGE_NAME)/src/cpfs
	cp -rp src/alinas/mount_alinas $(PACKAGE_NAME)/src/alinas
	cp -rp src/alinas/watchdog $(PACKAGE_NAME)/src/alinas
	cp -p src/alinas/efc_process.py $(PACKAGE_NAME)/src/alinas
	cp -p src/alinas/process_probe.py $(PACKAGE_NAME)/src/alinas
	cp -p src/alinas/cpu_resource.py $(PACKAGE_NAME)/src/alinas
	cp -p src/alinas/arms_bootstrap.py $(PACKAGE_NAME)/src/alinas
	cp -p src/alinas/arms_dependency_install.sh $(PACKAGE_NAME)/src/alinas

	cp -rp dist/nas_agent $(PACKAGE_NAME)/dist
	cp -rp src/alinas/nas_agent $(PACKAGE_NAME)/src/alinas
	rm -f $(PACKAGE_NAME)/src/alinas/nas_agent/identifier-generator.c

	cp -rp dist/arms-agent $(PACKAGE_NAME)/dist

	tar -czf $(SOURCE_TARBALL) $(PACKAGE_NAME)/*

.PHONY: specfile
specfile: clean
	ln -sf dist/$(SPECFILE) $(SPECFILE)

.PHONY: sources
sources: tarball specfile

.PHONY: rpm-only
rpm-only: rpm-only-generic rpm-only-al7 rpm-only-al8 rpm-only-el7 rpm-only-el8 rpm-only-lp15

.PHONY: rpm-only-al7
rpm-only-al7:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .al7" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.al7.*.rpm build
	for file in build/*.al7.*.rpm; do dest=$$(echo $$file | sed s/[^.]*\.rpm/noarch.rpm/g); mv $$file $$dest; done

.PHONY: rpm-only-al8
rpm-only-al8:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .al8" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.al8.*.rpm build

.PHONY: rpm-only-el7
rpm-only-el7:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .el7" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.el7.*rpm build

.PHONY: rpm-only-el8
rpm-only-el8:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .el8" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.el8.*rpm build

.PHONY: rpm-only-lp15
rpm-only-lp15:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .lp15" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.lp15.*rpm build

.PHONY: rpm-only-generic
rpm-only-generic:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
	--define "_topdir `pwd`/$(BUILD_DIR)" \
	--define "version `cat VERSION|awk -F- '{print $$1}'`" \
	--define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
	--define "dist .generic" \
	--define "arch x86_64"
	cp $(BUILD_DIR)/RPMS/*/*.generic.*rpm build

.PHONY: rpm-arm-only
rpm-arm-only: rpm-arm-al8 rpm-arm-generic

.PHONY: rpm-arm-al8
rpm-arm-al8:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
        --define "_topdir `pwd`/$(BUILD_DIR)" \
        --define "version `cat VERSION|awk -F- '{print $$1}'`" \
        --define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
        --define "dist .al8" \
        --define "arch aarch64"
	cp $(BUILD_DIR)/RPMS/*/*.al8.*.rpm build

.PHONY: rpm-arm-generic
rpm-arm-generic:
	mkdir -p $(BUILD_DIR)/{SPECS,COORD_SOURCES,DATA_SOURCES,BUILD,RPMS,SOURCES,SRPMS}
	cp $(SPECFILE) $(BUILD_DIR)/SPECS
	cp $(SOURCE_TARBALL) $(BUILD_DIR)/SOURCES
	rpmbuild -ba $(BUILD_DIR)/SPECS/$(SPECFILE) \
        --define "_topdir `pwd`/$(BUILD_DIR)" \
        --define "version `cat VERSION|awk -F- '{print $$1}'`" \
        --define "build_id `cat VERSION|awk -F- '{print $$2}'`.$(BUILD_ID)" \
        --define "dist .generic" \
        --define "arch aarch64"
	cp $(BUILD_DIR)/RPMS/*/*.generic.*.rpm build

.PHONY: install-rpm
install-rpm:
	yum install -y rpm-build

.PHONY: rpm
rpm: id-gen sources rpm-only

.PHONY: rpm-arm
rpm-arm: id-gen sources rpm-arm-only

.PHONY: deb
deb:
	./build-deb.sh 

.PHONY: test
test:
	./test.sh

.PHONY: pack
pack:
	git archive HEAD -o alinas.tgz

.PHONY: tar
tar:
	./tar.sh
