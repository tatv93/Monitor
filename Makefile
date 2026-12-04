CXX := C:/msys64/mingw64/bin/g++.exe
TARGET := DocFlow.Monitor.Lite.exe
SRCS := main.cpp
OBJS := $(SRCS:.cpp=.o)

CXXFLAGS := -std=c++17 -O2 -Os -ffunction-sections -fdata-sections -static -mwindows
LDFLAGS := -Wl,--gc-sections -s

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $(OBJS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(OBJS) $(TARGET)
