# POSIX SBOM for the wolfHSM library. The public POSIX Makefiles
# include this file. The engine is not in this tree. See docs/SBOM.md.
#
# Set WOLFHSM_SBOM_CFLAGS to replace $(CFLAGS) $(DEF) $(INC).
# NOCRYPTO=1 records no wolfSSL dependency.

ifeq ($(filter sbom,$(MAKECMDGOALS)),)

else

ifeq ($(WOLFHSM_DIR),)
$(error mk/sbom.mk needs WOLFHSM_DIR)
endif

_WH_SBOM_ROOT := $(abspath $(WOLFHSM_DIR))
ifeq ($(WOLFHSM_PORT_DIR),)
_WH_SBOM_PORT := $(_WH_SBOM_ROOT)/port/posix
else
_WH_SBOM_PORT := $(abspath $(WOLFHSM_PORT_DIR))
endif

# A packed tree, the wolfSSL tree, then an explicit checkout.
_WH_SBOM_MK :=
_WH_SBOM_MK += $(wildcard \
  $(_WH_SBOM_ROOT)/tools/sbom/build/sbom.mk)
ifneq ($(WOLFSSL_DIR),)
_WH_SBOM_MK += $(wildcard \
  $(abspath $(WOLFSSL_DIR))/tools/sbom/build/sbom.mk)
endif
ifneq ($(SBOM_TOOLKIT),)
_WH_SBOM_MK += $(wildcard \
  $(abspath $(SBOM_TOOLKIT))/share/build/sbom.mk)
endif
_WH_SBOM_MK := $(firstword $(_WH_SBOM_MK))

ifeq ($(_WH_SBOM_MK),)
$(error wolfhsm: the SBOM engine is not in this tree. See docs/SBOM.md)
endif

_WH_SBOM_LOG := $(_WH_SBOM_ROOT)/ChangeLog.md
SBOM_VERSION := $(shell sed -n \
  's/^\# wolfHSM Release v\([0-9][0-9.]*\).*/\1/p' \
  $(_WH_SBOM_LOG) | head -1)
ifeq ($(SBOM_VERSION),)
$(error ChangeLog.md has no wolfHSM Release version line)
endif

SBOM_NAME := wolfhsm
SBOM_ROOT := $(_WH_SBOM_ROOT)
SBOM_LICENSE_FILE := $(SBOM_ROOT)/LICENSE
SBOM_LICENSE_OVERRIDE := GPL-3.0-or-later
SBOM_COPYRIGHT_START := 2024
ifeq ($(WOLFHSM_SBOM_CFLAGS),)
_WH_SBOM_CFLAGS := $(CFLAGS) $(DEF) $(INC)
else
_WH_SBOM_CFLAGS := $(WOLFHSM_SBOM_CFLAGS)
endif
_WH_SBOM_SETTINGS := $(SBOM_ROOT)/wolfhsm/wh_settings.h
# WOLFSSL_LIB=1 does not define WOLFSSL_USER_SETTINGS. The engine
# adds that macro on a --cflags capture, and wh_settings.h would
# then read user_settings.h. Expand the build flags here instead.
# Keep -D and -I, including a split value and -isystem. Other
# flags write dep files or select the target compiler.
ifeq ($(WOLFSSL_LIB),1)
_WH_SBOM_OPTIONS := $(CURDIR)/.wolfhsm-sbom-options.h
SBOM_PREREQS += $(_WH_SBOM_OPTIONS)
SBOM_OPTIONS_H := $(_WH_SBOM_OPTIONS)
SBOM_CFLAGS :=
SBOM_SETTINGS_H :=
.PHONY: $(_WH_SBOM_OPTIONS)
$(_WH_SBOM_OPTIONS):
	set -e; set -- $(_WH_SBOM_CFLAGS); flags=; \
	while [ $$# -gt 0 ]; do \
	  t=$$1; shift; \
	  case $$t in \
	    -I|-D|-isystem) \
	      test $$# -gt 0 || exit 1; \
	      flags="$$flags $$t $$1"; shift ;; \
	    -I*|-D*|-isystem*) flags="$$flags $$t" ;; \
	  esac; \
	done; \
	$(HOSTCC) -dM -E $$flags \
	  -include $(_WH_SBOM_SETTINGS) \
	  -x c /dev/null > $@ || { rm -f $@; exit 1; }
else
SBOM_CFLAGS := $(_WH_SBOM_CFLAGS)
SBOM_SETTINGS_H := $(_WH_SBOM_SETTINGS)
endif
SBOM_INCLUDE_DIRS :=
ifneq ($(CONFIG_DIR),)
SBOM_INCLUDE_DIRS += $(abspath $(CONFIG_DIR))
endif
SBOM_INCLUDE_DIRS += $(abspath $(CURDIR)) $(SBOM_ROOT)
SBOM_INCLUDE_DIRS += $(_WH_SBOM_PORT)
ifneq ($(WOLFSSL_DIR),)
SBOM_INCLUDE_DIRS += $(abspath $(WOLFSSL_DIR))
endif
SBOM_SRCS := $(wildcard $(SBOM_ROOT)/src/*.c)
SBOM_SRCS += $(wildcard $(_WH_SBOM_PORT)/*.c)
SBOM_MACRO_PREFIX := WOLFHSM_
ifeq ($(NOCRYPTO),1)
SBOM_DEP_WOLFSSL := no
else
SBOM_DEP_WOLFSSL := yes
SBOM_DEP_WOLFCRYPT := yes
ifeq ($(SBOM_WOLFSSL_VERSION),)
ifeq ($(wildcard $(abspath $(WOLFSSL_DIR))/wolfssl/version.h),)
$(error wolfhsm: WOLFSSL_DIR has no wolfssl/version.h. See docs/SBOM.md)
endif
endif
endif

include $(_WH_SBOM_MK)

endif

# There is no SBOM for a test program, a benchmark, or an example.
sbom-app:
	@echo "wolfhsm: make sbom records the library. See docs/SBOM.md" >&2
	@exit 1

.PHONY: sbom-app
