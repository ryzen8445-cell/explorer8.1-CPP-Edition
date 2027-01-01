CXX := C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe
# -O0 keeps cc1plus below the host's constrained commit limit; -O1/-O2 on the
# monolithic dllmain.cpp translation unit exhausts commit during compilation.
CXXFLAGS := -std=c++20 -O0 -Wall -Wextra -static-libgcc -static-libstdc++
LDFLAGS := -shared

.PHONY: all clean patch tools tests dist sandbox-payload

all: wrp81.dll settingsyncpolicy.dll

wrp81.dll: src/dllmain.cpp src/com_hooks.cpp src/com_hooks.h src/apvisual_stub.h src/diagnostic_classes.h src/desktop_probe.h src/desktop_context_probe.h src/clock_probe.h wrp81.def
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32 -lgdi32

settingsyncpolicy.dll: src/settingsyncpolicy.cpp settingsyncpolicy.def
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ src/settingsyncpolicy.cpp settingsyncpolicy.def

tools/pe_patch.exe: tools/pe_patch.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/patch_uxtheme81.exe: tools/patch_uxtheme81.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_settingsync_policy.exe: tools/test_settingsync_policy.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_delay_import_patch.exe: tools/test_delay_import_patch.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_desktop_creation_check.exe: tools/test_desktop_creation_check.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_taskbar_com_proxy.exe: tools/test_taskbar_com_proxy.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< -lole32

tools/test_taskbar_theme_layout.exe: tools/test_taskbar_theme_layout.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< -luxtheme -luser32 -lole32

tools/test_apvisual_stub.exe: tools/test_apvisual_stub.cpp src/apvisual_stub.h
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_desktop_probe.exe: tools/test_desktop_probe.cpp src/desktop_probe.h
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_desktop_context_probe.exe: tools/test_desktop_context_probe.cpp src/desktop_context_probe.h
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_clock_probe.exe: tools/test_clock_probe.cpp src/clock_probe.h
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

tools/test_alpha4_features.exe: tools/test_alpha4_features.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_aerolite_override.exe: tools/test_aerolite_override.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/test_twinui_9c670_subcall_probe.exe: tools/test_twinui_9c670_subcall_probe.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

tools/sp_hook_fixture.dll: tools/sp_hook_fixture.cpp
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $<

tools: tools/pe_patch.exe

tests: tools/test_settingsync_policy.exe tools/test_delay_import_patch.exe tools/test_desktop_creation_check.exe tools/test_taskbar_com_proxy.exe tools/test_taskbar_theme_layout.exe tools/test_apvisual_stub.exe tools/test_dcomp_create_device.exe tools/test_diagnostic_classes.exe tools/test_raise_fail_fast_hook.exe tools/test_pcshell_site_probe.exe tools/test_serviceprovider_vtable28_probe.exe tools/test_twinui_vtable38_probe.exe tools/test_pcshell_cocreate_diagnostic.exe tools/test_pcshell_global_diagnostic.exe tools/test_createwindowinband_shim.exe tools/test_user32_ordinal2564_shim.exe tools/test_user32_ordinal_pair.exe tools/test_twinui_9c670_branch_probe.exe tools/test_twinui_9c670_subcall_probe.exe tools/test_desktop_probe.exe tools/test_desktop_context_probe.exe tools/test_clock_probe.exe tools/sp_hook_fixture.dll tools/test_alpha4_features.exe tools/test_aerolite_override.exe

explorer_wrp.exe: explorer.exe wrp81.dll tools/pe_patch.exe
	.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe

patch: explorer_wrp.exe

dist: explorer_wrp.exe wrp81.dll settingsyncpolicy.dll tools/patch_uxtheme81.exe
	cmd /c if not exist dist mkdir dist
	cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
	cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
	cmd /c type nul > dist\explorer.exe.local
	cmd /c copy /Y wrp81.dll dist\wrp81.dll
	cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
	.\tools\patch_uxtheme81.exe "D:\WINDOWS ISOS\uxtheme.dll" dist\uxtheme.dll
	cmd /c if not exist dist\themes\win81\en-US mkdir dist\themes\win81\en-US
	cmd /c if not exist dist\themes\win81\Shell\NormalColor\en-US mkdir dist\themes\win81\Shell\NormalColor\en-US
	cmd /c copy /Y "D:\WINDOWS ISOS\Resources\Themes\aero\aero.msstyles" dist\themes\win81\aero.msstyles
	cmd /c copy /Y "D:\WINDOWS ISOS\Resources\Themes\aero\en-US\aero.msstyles.mui" dist\themes\win81\en-US\aero.msstyles.mui
	cmd /c copy /Y "D:\WINDOWS ISOS\Resources\Themes\aero\Shell\NormalColor\shellstyle.dll" dist\themes\win81\Shell\NormalColor\shellstyle.dll
	cmd /c copy /Y "D:\WINDOWS ISOS\Resources\Themes\aero\Shell\NormalColor\en-US\shellstyle.dll.mui" dist\themes\win81\Shell\NormalColor\en-US\shellstyle.dll.mui

sandbox-payload: dist
	cmd /c if not exist sandbox\payload mkdir sandbox\payload
	-cmd /c del /Q sandbox\payload\*.* 2>NUL
	-cmd /c rmdir /S /Q sandbox\payload\themes 2>NUL
	cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
	cmd /c copy /Y dist\explorer.exe.local sandbox\payload\explorer.exe.local
	cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
	cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
	cmd /c copy /Y dist\uxtheme.dll sandbox\payload\uxtheme.dll
	cmd /c xcopy /E /I /Y dist\themes sandbox\payload\themes >NUL
	cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
	cmd /c copy /Y sandbox\clockprobe\clock_probe_run.ps1 sandbox\payload\clock_probe_run.ps1
	cmd /c copy /Y sandbox\clockprobe\clock_probe.ps1 sandbox\payload\clock_probe.ps1
	cmd /c copy /Y sandbox\menuprobe\menu_probe_run.ps1 sandbox\payload\menu_probe_run.ps1
	cmd /c copy /Y sandbox\menuprobe\menu_probe.ps1 sandbox\payload\menu_probe.ps1

clean:
	-cmd /c del /Q wrp81.dll settingsyncpolicy.dll explorer_wrp.exe .\tools\pe_patch.exe .\tools\test_settingsync_policy.exe .\tools\test_delay_import_patch.exe .\tools\test_desktop_creation_check.exe .\tools\test_taskbar_com_proxy.exe .\tools\test_apvisual_stub.exe .\tools\test_dcomp_create_device.exe .\tools\test_diagnostic_classes.exe .\tools\test_raise_fail_fast_hook.exe .\tools\test_pcshell_site_probe.exe .\tools\test_serviceprovider_vtable28_probe.exe .\tools\test_twinui_vtable38_probe.exe .\tools\test_pcshell_cocreate_diagnostic.exe .\tools\test_pcshell_global_diagnostic.exe .\tools\test_createwindowinband_shim.exe .\tools\test_user32_ordinal2564_shim.exe .\tools\test_twinui_9c670_branch_probe.exe .\tools\test_twinui_9c670_subcall_probe.exe .\tools\test_desktop_probe.exe .\tools\test_desktop_context_probe.exe .\tools\sp_hook_fixture.dll .\tools\test_alpha4_features.exe 2>NUL
