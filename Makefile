CXX := C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe
SHELL := C:/Users/Ryzen/Desktop/w64devkit/bin/sh.exe
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++
LDFLAGS := -shared

.PHONY: all clean patch tools tests dist sandbox-payload theme-assets

all: wrp81.dll settingsyncpolicy.dll

wrp81.dll: src/dllmain.cpp src/com_hooks.cpp src/com_hooks.h src/apvisual_stub.h src/diagnostic_classes.h wrp81.def
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32

settingsyncpolicy.dll: src/settingsyncpolicy.cpp settingsyncpolicy.def
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ src/settingsyncpolicy.cpp settingsyncpolicy.def

tools/pe_patch.exe: tools/pe_patch.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_settingsync_policy.exe: tools/test_settingsync_policy.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_delay_import_patch.exe: tools/test_delay_import_patch.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_desktop_creation_check.exe: tools/test_desktop_creation_check.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_taskbar_com_proxy.exe: tools/test_taskbar_com_proxy.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< -lole32

tools/test_apvisual_stub.exe: tools/test_apvisual_stub.cpp src/apvisual_stub.h
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_dcomp_create_device.exe: tools/test_dcomp_create_device.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_diagnostic_classes.exe: tools/test_diagnostic_classes.cpp src/diagnostic_classes.h
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_raise_fail_fast_hook.exe: tools/test_raise_fail_fast_hook.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_pcshell_site_probe.exe: tools/test_pcshell_site_probe.cpp src/diagnostic_classes.h wrp81.def
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_serviceprovider_vtable28_probe.exe: tools/test_serviceprovider_vtable28_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_twinui_vtable38_probe.exe: tools/test_twinui_vtable38_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_pcshell_cocreate_diagnostic.exe: tools/test_pcshell_cocreate_diagnostic.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_pcshell_global_diagnostic.exe: tools/test_pcshell_global_diagnostic.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_createwindowinband_shim.exe: tools/test_createwindowinband_shim.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_user32_ordinal2564_shim.exe: tools/test_user32_ordinal2564_shim.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_user32_ordinal_pair.exe: tools/test_user32_ordinal_pair.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_twinui_9c670_branch_probe.exe: tools/test_twinui_9c670_branch_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_twinui_9c670_subcall_probe.exe: tools/test_twinui_9c670_subcall_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_appframe_boundary_probe.exe: tools/test_appframe_boundary_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_applicationframe_iat_hook.exe: tools/test_applicationframe_iat_hook.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_twinui_framewrapper_setwindowband_hook.exe: tools/test_twinui_framewrapper_setwindowband_hook.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_trackpopupmenu_iat_hook.exe: tools/test_trackpopupmenu_iat_hook.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/sp_hook_fixture.dll: tools/sp_hook_fixture.cpp
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $<

tools/test_theme_guard.exe: tools/test_theme_guard.cpp src/theme_guard.h
	$(CXX) $(CXXFLAGS) -o $@ $< -lversion

tools/test_theme_probe.exe: tools/test_theme_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_theme_signature_bypass.exe: tools/test_theme_signature_bypass.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools: tools/pe_patch.exe

tests: tools/test_settingsync_policy.exe tools/test_delay_import_patch.exe tools/test_desktop_creation_check.exe tools/test_taskbar_com_proxy.exe tools/test_apvisual_stub.exe tools/test_dcomp_create_device.exe tools/test_diagnostic_classes.exe tools/test_raise_fail_fast_hook.exe tools/test_pcshell_site_probe.exe tools/test_serviceprovider_vtable28_probe.exe tools/test_twinui_vtable38_probe.exe tools/test_pcshell_cocreate_diagnostic.exe tools/test_pcshell_global_diagnostic.exe tools/test_createwindowinband_shim.exe tools/test_user32_ordinal2564_shim.exe tools/test_user32_ordinal_pair.exe tools/test_twinui_9c670_branch_probe.exe tools/test_twinui_9c670_subcall_probe.exe tools/test_appframe_boundary_probe.exe tools/test_applicationframe_iat_hook.exe tools/test_twinui_framewrapper_setwindowband_hook.exe tools/test_trackpopupmenu_iat_hook.exe tools/sp_hook_fixture.dll tools/test_theme_guard.exe tools/test_theme_probe.exe tools/test_theme_signature_bypass.exe

explorer_wrp.exe: explorer.exe wrp81.dll tools/pe_patch.exe
	./tools/pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe

patch: explorer_wrp.exe

dist: explorer_wrp.exe wrp81.dll settingsyncpolicy.dll
	cmd /c if not exist dist mkdir dist
	cmd /c copy /Y explorer_wrp.exe dist\\explorer_wrp.exe
	cmd /c copy /Y explorer_wrp.exe dist\\explorer.exe
	cmd /c type nul > dist\\explorer.exe.local
	cmd /c copy /Y wrp81.dll dist\\wrp81.dll
	cmd /c copy /Y settingsyncpolicy.dll dist\\settingsyncpolicy.dll

sandbox-payload: dist
	cmd /c if not exist sandbox\\payload mkdir sandbox\\payload
	cmd /c copy /Y dist\\explorer.exe sandbox\\payload\\explorer.exe
	cmd /c copy /Y dist\\wrp81.dll sandbox\\payload\\wrp81.dll
	cmd /c copy /Y dist\\settingsyncpolicy.dll sandbox\\payload\\settingsyncpolicy.dll
	cmd /c copy /Y sandbox\\harness\\run_wrp81_sandbox.ps1 sandbox\\payload\\run_wrp81_sandbox.ps1

WIN81_THEME_SRC ?= D:/WINDOWS ISOS/Resources/Themes/aero
THEME_ASSET_DIR := sandbox/payload/themes/win81

theme-assets:
	powershell -NoProfile -ExecutionPolicy Bypass -File tools/theme/Stage-Win81Theme.ps1 -Source "$(WIN81_THEME_SRC)" -Destination "$(THEME_ASSET_DIR)"
	cmd /c if not exist sandbox\\payload\\theme mkdir sandbox\\payload\\theme
	cmd /c copy /Y tools\\theme\\Apply-Win81Theme.ps1 sandbox\\payload\\theme\\Apply-Win81Theme.ps1

clean:
	cmd /c del /Q wrp81.dll settingsyncpolicy.dll explorer_wrp.exe tools\\pe_patch.exe tools\\test_settingsync_policy.exe tools\\test_delay_import_patch.exe tools\\test_desktop_creation_check.exe tools\\test_taskbar_com_proxy.exe tools\\test_apvisual_stub.exe tools\\test_dcomp_create_device.exe tools\\test_diagnostic_classes.exe tools\\test_raise_fail_fast_hook.exe tools\\test_pcshell_site_probe.exe tools\\test_serviceprovider_vtable28_probe.exe tools\\test_twinui_vtable38_probe.exe tools\\test_pcshell_cocreate_diagnostic.exe tools\\test_pcshell_global_diagnostic.exe tools\\test_createwindowinband_shim.exe tools\\test_user32_ordinal2564_shim.exe tools\\test_twinui_9c670_branch_probe.exe tools\\test_twinui_9c670_subcall_probe.exe tools\\test_appframe_boundary_probe.exe tools\\test_applicationframe_iat_hook.exe tools\\test_twinui_framewrapper_setwindowband_hook.exe tools\\test_trackpopupmenu_iat_hook.exe tools\\sp_hook_fixture.dll tools\\test_theme_guard.exe tools\\test_theme_probe.exe tools\\test_theme_signature_bypass.exe

