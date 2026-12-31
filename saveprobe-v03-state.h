/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SAVEPROBE_V03_STATE_H
#define SAVEPROBE_V03_STATE_H
#include <stdbool.h>
#include <string.h>

enum lnc_result { LNC_ERROR, LNC_EMPTY_CANDIDATE, LNC_UNRESOLVED, LNC_TITLE };
static inline bool valid_title(const char *s) {
    return s && strlen(s)==9 && (!strncmp(s,"PPSA",4)||!strncmp(s,"CUSA",4)) && strspn(s+4,"0123456789")==5;
}
static inline enum lnc_result classify_lnc(int app,const char *s) {
    /* -1 and 0 are observed no-big-app candidates, not an idle guarantee. */
    if(app==-1 || app==0) return LNC_EMPTY_CANDIDATE;
    if(app<0) return LNC_ERROR;
    return valid_title(s)?LNC_TITLE:LNC_UNRESOLVED;
}
enum event { EV_NONE, EV_START, EV_SWITCH, EV_CLOSE_CANDIDATE };
struct tracker { int app; char title[10]; unsigned empty_streak; bool corroborated; };
static inline enum event observe(struct tracker *t, enum lnc_result lnc,
                                 int app, const char *title, bool proc_ok,
                                 bool matching, bool other_titles) {
    if(lnc==LNC_TITLE) {
        bool had=t->app>0;
        bool same=had && t->app==app && !strcmp(t->title,title);
        if(!same) { t->app=app; memcpy(t->title,title,10); t->corroborated=false; }
        t->corroborated |= proc_ok && matching;
        t->empty_streak=0;
        return same?EV_NONE:had?EV_SWITCH:EV_START;
    }
    if(lnc!=LNC_EMPTY_CANDIDATE || !proc_ok || matching || other_titles) {
        t->empty_streak=0; return EV_NONE;
    }
    if(t->app<=0) return EV_NONE;
    if(++t->empty_streak<2) return EV_NONE;
    t->app=0; t->empty_streak=0; /* keep title and corroboration for the event */
    return EV_CLOSE_CANDIDATE;
}
#endif
