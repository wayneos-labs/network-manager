cmake_minimum_required(VERSION 3.20)
project(network-manager VERSION 0.1.0 LANGUAGES C)
set(APP_VERSION "${PROJECT_VERSION}-alpha")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(DEPS REQUIRED IMPORTED_TARGET gio-2.0 notcurses-core libnm libqrencode)

add_executable(network-manager
  src/main.c
  src/ui.c
  src/nm.c
  src/wifi.c
  src/agent.c
  src/tray.c
  src/qr.c
  src/conn.c
  src/wg.c
  src/vpn.c
  src/diag.c
  src/traffic.c
  src/lan.c
  src/config.c)
target_link_libraries(network-manager PRIVATE PkgConfig::DEPS)
target_compile_definitions(network-manager PRIVATE APP_VERSION="${APP_VERSION}")
target_compile_options(network-manager PRIVATE -Wall -Wextra)
# warn about libnm API newer than the target system's NetworkManager
target_compile_definitions(network-manager PRIVATE
  NM_VERSION_MIN_REQUIRED=NM_VERSION_1_46 NM_VERSION_MAX_ALLOWED=NM_VERSION_1_46)

include(GNUInstallDirs)
install(TARGETS network-manager)

install(DIRECTORY data/icons/ DESTINATION ${CMAKE_INSTALL_DATADIR}/icons)
install(DIRECTORY gnome-shell-extension/
        DESTINATION ${CMAKE_INSTALL_DATADIR}/gnome-shell/extensions/network-manager@wayneos-labs.github.io)

# GTK only sees new icons once the theme cache is refreshed (skipped for
# staged installs: packaging triggers do it there)
install(CODE "
  find_program(GTK_ICON_CACHE gtk-update-icon-cache)
  set(icons \"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_DATADIR}/icons/hicolor\")
  if(GTK_ICON_CACHE AND \"\$ENV{DESTDIR}\" STREQUAL \"\")
    message(STATUS \"Updating icon cache: \${icons}\")
    execute_process(COMMAND \${GTK_ICON_CACHE} -q -t -f \${icons})
  endif()
")

# App-drawer entry; Exec gets the install-time prefix (works with --prefix)
install(CODE "
  file(READ \"${CMAKE_CURRENT_SOURCE_DIR}/data/network-manager.desktop.in\" desktop)
  string(REPLACE \"@BINDIR@\" \"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}\" desktop \"\${desktop}\")
  set(dest \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_DATADIR}/applications\")
  message(STATUS \"Installing: \${dest}/network-manager.desktop\")
  file(WRITE \"\${dest}/network-manager.desktop\" \"\${desktop}\")
")

# Ubuntu package: cd build && cpack -G DEB
# "network-manager" is Ubuntu's NetworkManager package
set(CPACK_PACKAGE_NAME network-manager-tui)
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Terminal network manager for NetworkManager")
set(CPACK_PACKAGE_CONTACT "wayneos-labs <370196518+wayneos-labs@users.noreply.github.com>")
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
string(REPLACE "-" "~" CPACK_DEBIAN_PACKAGE_VERSION "${APP_VERSION}")
set(CPACK_DEBIAN_PACKAGE_SECTION utils)
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE https://github.com/wayneos-labs/network-manager)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "network-manager")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "wireguard-tools, iputils-ping, mtr-tiny, curl, nmap")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
include(CPack)
