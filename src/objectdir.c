/*
 * bof-objectdir [path] [depth] [max]
 *
 * Walk the NT object-manager namespace with NtOpenDirectoryObject /
 * NtQueryDirectoryObject.  Defaults to the root, two levels deep.  Useful
 * for \Device, \BaseNamedObjects, \Callback, \Sessions and rootkit artifacts.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "objhelp.h"

void go(char *args, int alen)
{
    datap parser;
    char *path;
    int plen, depth = 1, max = 500;
    char root[1024];
    int budget;

    BeaconDataParse(&parser, args, alen);
    path = BeaconDataExtract(&parser, &plen);
    depth = BeaconDataInt(&parser);
    max = BeaconDataInt(&parser);
    if (!path || !path[0]) path = "\\";
    if (depth < 0 || depth > 6) depth = 1;
    if (max <= 0 || max > 5000) max = 500;

    if (path[0] != '\\') {
        bof_snprintf(root, sizeof(root), "\\%s", path);
        path = root;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ object manager: %s ================\n", path);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] depth %d, output budget %d\n", depth, max);
    budget = max;
    bof_obj_list(path, 0, depth, &budget);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d entr%s shown\n",
                 max - budget, (max - budget) == 1 ? "y" : "ies");
}
