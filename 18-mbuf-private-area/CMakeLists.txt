set(TARGET_NAME "mbuf-private-area")

add_executable(${TARGET_NAME}
  main.cpp
)

include(../dpdk-tutorials.cmake)

