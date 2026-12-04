/*
 * jni_md.h for every target the JNI glue is cross-compiled for, so one
 * jni.h from any JDK serves them all (the JDK's own jni_md.h is per host OS).
 * The types match the JNI specification on every 64-bit platform.
 */
#ifndef FASTSLHDSA_JNI_MD_H
#define FASTSLHDSA_JNI_MD_H

#include <stdint.h>

#if defined(_WIN32)
#define JNIEXPORT __declspec(dllexport)
#define JNIIMPORT __declspec(dllimport)
#define JNICALL __stdcall
#else
#define JNIEXPORT __attribute__((visibility("default")))
#define JNIIMPORT __attribute__((visibility("default")))
#define JNICALL
#endif

typedef int32_t jint;
typedef int64_t jlong;
typedef signed char jbyte;

#endif
