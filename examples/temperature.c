#include <stdio.h>
#include <stdlib.h>

static const char *classify(int celsius) {
    if (celsius <= 0) return "freezing";
    if (celsius >= 30) return "hot";
    return "mild";
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: temperature CELSIUS\n");
        return 1;
    }
    puts(classify(atoi(argv[1])));
    return 0;
}
