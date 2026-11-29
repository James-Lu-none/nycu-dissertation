# Experimental DG dependence-chop backend. Build target-graph:llvm14 first.
FROM target-graph:llvm14

ARG DG_COMMIT=dc3615d03fedfce62f37604b45d22e31c9d7e557

# Build the exact official source checked into the pinned submodule.  The
# project-owned source below is a metadata/report adapter, not a slicer.
COPY third_party/dg /opt/dg
COPY src/target_graph/dg/DG_COMMIT /tmp/DG_COMMIT
RUN test "$(tr -d '\n' < /tmp/DG_COMMIT)" = "$DG_COMMIT" && \
    rm -f /opt/dg/.git /tmp/DG_COMMIT

COPY src/target_graph/dg/targetgraph_dg_chop.cpp \
     /opt/dg/tools/targetgraph-dg-chop.cpp
RUN printf '\nadd_executable(targetgraph-dg-chop targetgraph-dg-chop.cpp)\ntarget_link_libraries(targetgraph-dg-chop PRIVATE dgllvmdg PRIVATE ${llvm_irreader})\n' \
      >> /opt/dg/tools/CMakeLists.txt && \
    cmake -S /opt/dg -B /opt/dg/build -G Ninja \
      -DLLVM_DIR=/usr/lib/llvm-14/lib/cmake/llvm \
      -DLLVM_LINK_DYLIB=ON -DBUILD_TESTING=OFF \
      -DENABLE_FUZZING=OFF -DCMAKE_BUILD_TYPE=Release && \
    cmake --build /opt/dg/build --target llvm-slicer targetgraph-dg-chop -j 2 && \
    test -x /opt/dg/build/tools/llvm-slicer && \
    test -x /opt/dg/build/tools/targetgraph-dg-chop && \
    ln -s /opt/dg/build/tools/llvm-slicer /usr/local/bin/llvm-slicer && \
    ln -s /opt/dg/build/tools/targetgraph-dg-chop \
          /usr/local/bin/targetgraph-dg-chop

LABEL org.opencontainers.image.source="https://github.com/mchalupa/dg"
LABEL org.opencontainers.image.description="Pinned LLVM14 DG dependence-chop adapter"
