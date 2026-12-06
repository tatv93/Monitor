CXX := C:/msys64/mingw64/bin/g++.exe
RC  := C:/msys64/mingw64/bin/windres.exe
TARGET := DocFlow.Monitor.Lite.exe
OBJS := main.o app_rc.o

CXXFLAGS := -std=c++17 -O2 -Os -ffunction-sections -fdata-sections -static -mwindows
LDFLAGS := -Wl,--gc-sections -s -lbcrypt -lncrypt -lcrypt32 -ladvapi32 -lole32 -loleaut32 -lgdi32 -luser32 -luuid

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Embedded manifest; changing it (or app.manifest) needs a clean build.
app_rc.o: app.rc app.manifest
	$(RC) -O coff -i app.rc -o app_rc.o

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(OBJS) $(TARGET)
