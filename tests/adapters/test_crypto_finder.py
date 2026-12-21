"""crypto-finder adapter tests (need a crypto-finder checkout: see the plugin_registry fixture).

The scan fixture below is a synthetic 8192-byte image: random filler with three catalog tables embedded,
produced by the plugin's own ``crypto_finder.core`` (the AES S-box, the SHA-256 round constants little
endian, and the ML-KEM zetas), bundled as a zlib-compressed, base64-encoded constant.  It contains no
compiler output and no third-party code.  The SHA-256 round constants used by the score_functions and
identify_constant tests are the public FIPS 180-4 constants.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import zlib
from types import SimpleNamespace

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import crypto_finder as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, RAW_BYTES, StrictValidator, ToolSpec, current_context
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

SCAN = "crypto-finder.scan_file"
SCORE = "crypto-finder.score_functions"
IDENTIFY = "crypto-finder.identify_constant"

SCAN_FIXTURE_SHA = "95b1121f6874bea267208e07da7ecf73d9ab72e41ab3e07bbccb12a47fd7fb37"
SCAN_FIXTURE = zlib.decompress(base64.b64decode("""
eNoBACD/3xVmYPXXhw6V+GxrnlwnYSwjuS0EoLwAHwa36qmQorxt2v3PMP6kEExNOf3ETP9v8i1tani8ohRoxUKAbB41a6JsHAW8fw52VG1mpK
WAiMDU5/HY7uAKYSnlE1L+4thLwz0S++m2r1BsnQuqohXQKG+vlKzrlFk4Ts5Suq1FlU8ZL4iPWAXOdcbyfksdBYzeVzPpMyfY75jZATKPP8MW
8m3Y1VfLP2/cEQVeAiJHqGCIMPZuqmlkFzPXZLjF6wd1YEaxKY0IES96g0vCb6r6ENpAmcsv8YjiLWYQBO/fN4m5HodV0y5xS90kMi5KMZC3xd
d+AfqJyP0HFb+YEdet7oFjfHd78mtvxTABZyv+16t2yoLJffpZR/Ct1KKvnKRywLf9kyY2P/fMNKXl8XHYMRUExyPDGJYFmgcSgOLrJ7J1CYMs
GhtuWqBSO9azKeMvhFPRAO0g/LFbasu+OUpMWM/Q76r7Q00zhUX5An9QPJ+oUaNAj5KdOPW8ttohEP/z0s0ME+xfl0QXxKd+PWRdGXNggU/cIi
qQiEbuuBTeXgvb4DI6CkkGJFzC06xikZXkeefIN22N1U6pbFb06mV6rgi6eCUuHKa0xujddB9LvYuKcD61ZkgD9g5hNVe5hsEdnuH4mBFp2Y6U
mx6H6c5VKN+MoYkNv+ZCaEGZLQ+wVLsW2QKG7AMGchxC04fUZXWO0PvbQwspiAIxB+pZjp6pDNVzrLttLOgkbN+VRY7OPaG3M+YR8MGOG+m5dp
rtSr+Tkv4xgMuPP8N1lpKYhdMxfB6YL4pCkUQ3cc/7wLWl27XpW8JWOfER8Vmkgj+S1V4cq5iqB9gBW4MSvoUxJMN9DFV0Xb5y/rHegKcG3Jt0
8ZvBwWmb5IZHvu/GncEPzKEMJG8s6S2qhHRK3KmwXNqI+XZSUT6YbcYxqMgnA7DHf1m/8wvgxkeRp9VRY8oGZykpFIUKtyc4IRsu/G0sTRMNOF
NUcwpluwpqdi7JwoGFLHKSoei/oktmGqhwi0vCo1FsxxnoktEkBpnWhTUO9HCgahAWwaQZCGw3Hkx3SCe1vLA0swwcOUqq2E5Pypxb828uaO6C
j3RvY6V4FHjIhAgCx4z6/76Q62xQpPej+b7yeHHGP01BgiXmZfu1JWAQ8hZFUOtZuP4VL9egTfumPlIAVhHJtpc7DK7jG1Z3uWQTseJf6KXel0
CUilr4FxO/K2Qww3lPWf9WKbDwWB4bK5AtAKQBAMEGFArZDFIKdgJpB1ADJgR/B8EAHQPiCrwMOQLSBigBjwk7BcQF5gs4AMAINQWSBS4IFwJC
C1kJPwu2BzUDIQFLAbUM3AatBAAJ5QgHCIoCuQfRCXgCMQshACgFewcPCZsFJwPEAZ4FNAv+BWIJVwo5CskFiAKqCSYMywSOAxEAyQpHAlkKZQ
bTAvAITASBBWYK0QzpAPQCbAjHC+oLpwZzBuUK/QY3B7gDtQV/CqsDBAmFCVQJ3QIhCQwBgQIwBvoI9QeUDHcB9QkqCG0GJwQ/AdUK9QIzCDEC
ogkiCvQKRASTAQIEdwRmCNcKdgO6BrwEUgcFBD4Idwt1A2oIXob0V7DxZKPg3PL5sZNZvcFlj6ZicLMfknpwyootXyoUbCkdXCnxP638VRSq/q
dOKNtU89O4hLQ04C56UOP13gM/ZqLjuUYa1nB9F6OsZVbjThsb4AiiNjYDOuPULoIAVJ50Ig7TO53lXyZl0WY2cHHvhmKMQeTr8rD8J1WRf+Cc
jIZQecjtz7vLTniXUIKVLtE4IMlyZRAugnYhJxO3eTGu/wyphwKBCBA8sERaj3x5qlVSY2cxEeV5q2o1AAafIOQMyLjPnFX5lTYm3Vf8M10wC9
9FkynCu3rJ2ojLGTVGEF4+6zcR7TOHXo6YzrYikcnOV792vePRgSY+pRchQJQjDDMtheTuvzQzL1FzR4Vy6pVMhYDmz533CcLds6rjosZE+7Is
hKJa3fSgAStEMtZn1ivQxvvlOhIdYoJTPDSQGCp40re1bOsfQZilpATv19vC/QGqrzGblKonLwNiV5V3ydGyCCUzzd2ny9/XOrmLm1whapgwSR
dq4z+KZK88f3pE/KAJE04+d3/+xWqdATx3Dgu7GHFjDIt6Cr3nF7p5TGnKLxK5IBcBpY4bPnewdzOCz9K2RKV8BSkVBCEuPuiILqLartYBre7H
OxW5O2crBowFxd4y8zF1U/nu8i2ANqhiFUV83SY33jzw8eVyDFozKM8rfOLqXWasA8r6gpQJutIxAKl0ZzBtvT8gfLPmsQRzFVuTWMnGNuaoZw
T4nhXnrvAmNNenPzTKvVdVwEown96JUxnCZSeMEKjA/Ep7/LsE3LI1j5Nn+s0ARkguZObXiXmSYgyJi6FHSxe80BEvfiKPRiuu0MEyOA3UCfS5
+auGTMR5daOG98/uW/NpzDcUUqwUTdY8N+JLW6TFYLi8UJUrz5EXPW5HmqgmR1tMtg84JCuZ4hInScHMZIG4D8VoOt3cC8qdAw8p1vQ3Dus07j
8T2DaJDjWqHmd4jncujbIJ+6mybmGrXCNdLsLAqhfzpJQs9kytu0SpnOleO88qhxMkzQfwwUeSHgmn5/0YMJwOmllZ7eg9a3Ge3ro2sLESuchg
IYWSG7H1j0mYrVnL56ZIyTkT1E4LFJ8AoHk8QFE8PN1sGDRw/UMzZ2qbkfagQvkOErW6cezBBtAWgDyf9ZZnkAjiKDp3yXa779n7dKn1PVza1v
NUyvT+J5+kIlwf4DMl5zUpPEihNnPCb+MzrNnWHYKmkZuScGt3pyhzmNGgSxGiaRDn3ekih9e7sWWCttfufLLvK3hEl9qCd2Up7LYAp9HuMZUk
JSR7LR6aQdI2A447GqroxjnyKMmWPmNnV2hPvHfZ7pg8yO/gwfXYMio+Mq6IRzWHljrlhlJ6hK8qy9cB+xCzOBmaThKO4QGm6rSzie4xzZYx/H
J7zJQ6iSzk92rtVv4q9Ba7JNv2LS4xcbfIg7+mDPeimdmiOLuTzQvMKi/NV7klL4yk6qTgTZ994t5lF+tb9HzzbVQxTAlwgoIB+VN6v+KFIYHs
FqWuo0uja8q9CH+B9WEc1hjY2kg/XnUEpAG4g4o6kfdcjZiMr04CML8Cg+Zy6BGMx6NuBsbCVXDgIgTVISqSAcccYzHDwAKfDA+GRCknqT5L6f
FquL/VLo2+n6rmpHrbNYPx5jWlJzfMXHwtVYb/CsEDWVybX2RE31pfA8kXM6ik8do/QiqEN7S71WMfOXnEI0HqQALgL5F6SKuteUIj26RIOx8Y
3pRtsjl+OEG35MJL6Hd7A/0cJlUabm1DGPQiIdmD9IqGf5UsUXEs/cxgyn3bxowwvTj3Jiz1cc2QQurfFF6PzsmTGS35TlMEjcjW8ukPTZAtVi
taGLEirbcyAAFKrstl7/EFJYcKzP8iLbcReMRZdw40HKRvBmlinkSY1mYgklAI37NC+ybecToqsDyxTqEqvQfKxhcVZicgCghC9PXzabkkfuc+
zl4jOz/qJlkWVCsB+PcUzyremLQP1IAKdjZOy6Oov1JRmlvS7OkabJ2vRQG9JYdARvzADT48/oJsbvg5qmo2shc8VDqPE9zw7ECdRpdOvp4YgK
/I+vN5WhXSvG7AMVfqZxeI4WKAdU3/XxEg2fEyxymT45Pw4NNJmZcn5RXdbAphPbSe7KhvlTU8xtEjmb3OSJPxBXK5kbnXZVnJ9BvJxiVBOZWH
ODzc8hK+pvjq2w0DW5GTo/Gj3tYIJGBdWEOEtku+OehYz8hMaDLLilNGUJ1Vuw7WEYcm7fRgEDvPrAt4zTse5pnGNdoXiKvNKesUvseDfIQrrC
Z6kSeE7T1M4jg/j2uzEoQbG7u3Ni6xFVeOq3DXsDQVEkP8fbjzXGJ2kKL0SdELrB0XW+imtkEUGDKMVrmLvsJ1g9+1oOcR6JU9IMtzepoBX2cS
qduN193ldJOSQXZl+jX3x6CPvIlTN4jFtJ3Ab1tTyxFjXo9zHHqx+QkbkV3KJciFLZDj1aFDoyWmjORiCLj4HEIt5X5hej5prlOfQWNVGEoAjD
H5Dwy7j8VBKVnsHtpWQqdpnNY7QQTPzzPaKt3E5FxOSntA6jZp0EGxa0tw3hKrnqF+ALQmz61D0ipphW68znP+xEZ0nhG/p1C39gD2+ojze0jS
naZkwtub6/sx9+p3bNuPOMnlXUJ2HZHe/lY3gdMjRw9W8oaF6pFkSkUDNpf3FHRMfEBHTMxmBkhiMbRwocJYC9ctEWWsuPv/To3UConw5mXll/
BsORMLM/UPklSafUpuBmkUupE4AQdfDyivwLbJUjGsMP344yrvNuzddcdbKPvPMG8CXiTpKVajhOAY4jFrH+AcDf2rq12kTFhKWxNlT5GsOWFm
mABN5LNeKiIQSRKGxihBp0jTYsNBxySqEK/c09UV3RpHL+SSIWRK08twRYPx4+EyG2y5F7YdbAVO5UK2Ahn+mCiKVWQG5adgBOCd3SepOagh4H
JTpZSE+QbtW+JuZBnjJWnchYMkmqsg9GjR/MvMldG+UH4Ngb/uNMsBZ41hByX6wdOSF044oUx2f9/v2bytieVGkPgObWaApTs4qeLm8Srt2CO1
umzvYLm8UPaW2a2JLCxJCeApnlbIVO9kokJz6/ucR0ICH/ikjSp5sM2dtFEPBi6kcyPh8l2VAN/a6Wk4SaJyFsG05AFPXXquc6vnG4LVl9ngFD
5T9WqRunwa6Olui6/PhaY4AV8sK2YFtGWBFtwDD5SOpm4s9GTblriNUMG4zB6tozGOnubwyC20G/2EmrR755ltDgm1Uobl5rKj2C/CGS2pmifw
6I3xiJ0ajlvCHgmhgeDr92C0uHla/zfeO4jIAjDQN2QaCzHUKizGZwiTAJ9sULVvN6ywi1bE7Bny7fKe/18U79LNslaMA7FvbG7NvBMZGCJYN2
qKUa3HTr6EViKOdHToWj4TQDjhMShXsqnRHMUyFDA53aSC9B+vwwO2lrl5X+PYBnJFV3VH8vwCRBYavQnmehnob1czfbotACEE8aJzYsl9g5eR
E6rBDW1DV6F55W1buQbPQxqu4DJ0bpo0KI8EfuHtAP2lhEWkl0pCu3IhcILG6IVHf6/PVdKhQGfKCclGxYun++Okeeft+V+luSYr8+jxO8G58+
ug/DbRhl7bsDW7PMlFoian/j8o1AFG/zQl5ew19Jm9mNYf8g+Ch8lHB5IkNHDThpjMJqCKNq4/B8zUOltbpaTFu1BKhGAQ8CYa8e3tWLW1Z5KL
+jhktfJxr5Alc376TwVDBaAVPg5eH76CScwcqk9aXfgF2nKQTN9MYmLZ6ikYZHgImPydGvyBx/UIHAz01xOQySL7GhSDcgGlpXQt+NDwppErET
055JtnfWV3tnH1UY3tReMlEu/KkLM349Y70tsrj3VaE6dFA+oSD8BGJHxM9v6mnWPjkzvWky4snkCa+kKwah4eL22pwD/Jnk6OtPj7stIO0Uo5
IeBt/mCJ0Zni+sUAauETUd2bquVYYchn5kNkBW+M5Y6NUAsgLSAVzY/NPpQq3VlVRWDugdZCGFG77Z4HKzaGJzA9KKUoOw0YBIF0uEWC1h+aPv
Klb+H4mdGxAwfUidzjvJpx3Rx2WIjw10D0oidGS/wBA+ChxRjJ5wAOykHhIkYEhQOIqnYGGofllUAh3gjbSDg1iIPlVbUqfCYiWtRPVXGS06nt
lRYjaRT+USncGBiRpi25JJQe1vltCMBK2RXQlAfwGqo8PZvtbsYKKNx2msqCGiFhic2tgrQwoSd2ImqZZPfdy9poHbkSQrAS09bxUrP7hPayUT
NCnFOVMMB1vDfQIPd0e4gZNpkjicgy7rpm+gOU1lpfmf2sdQt7Zv6GMeZc6bf3usRcO4IVCxASI7LPr+EfuDEWtNonngQpM9ZUajWT+KWQdr67
qFRMhYETfgY0t7mObHW0G4LeNRhwhab6NY41ivj3mDHEPhm8tSLhUBTamtr+EPjgwOTu3WhADNWIfMuB18kCnl5zpk5uPZeQFcqmSh6wj/E+Kj
F7drZRgs8ClpboymtDxkIbfTZzhKuWzkIiKKbLCWJaW0NwIjYtGePFnIqP8GY1yBH6kzXfwNIWHQ0u+HIiSdOjAbcTB3bIwLdoFClgONpaK9+X
39mbsl4+6lD8XayorAcDuetlFbFlkOXeK1xhYneZBP/IVBIGe33YhXFiK2exvmbdyM7d1/5FtvPKUlxhNzQuJMK6fAD/srGUxu1GjVooUiETjF
kQmJU0/LtDswbKAi0xe0ryD3sTTgj+L/EVQ2n0pH63eHKgJNUpH109vEfDVeBtKohUlwIr6+wRZLo6IuoXn/cOPklEqKFeYZo9ZmihRP8kpBiS
IEN7lUjeMsPeX3xm0hCnQoX1g96+ZhQj+tmnXe3ViqF8xkMtTAK7wQpIXh9g3vJbEjN6rCUHV0Dl6mQe7sXrVMzsW+PKDQRI7qJbp8/oGNIg/O
D/E1NvNNfQzGS+NY1vCFVEi/ZfXsKSg3QAPGPDmls1pq5wgYAZ68SflwB4Cjxis+wG4pgts0LagwfUrDjTWAIiHoxefyOSdYBkJW7ssTIBNn4v
70kr0nwrCU6bM3+zxP+BN4jf6lBnvCAwoRiA20gic6WE9DsntFGsTHep7fxNNElZr7wWAQkC3HuPcxNveh43Vg19VMUSSOaFWl4fSokpwCkikC
5x3P8u8jHUKKKzgBmtdPnSOTKhYPBEykcD0cR6uXnCbUyL579RFDAjh+D86VpqWgdZk9A8xf4QEOs7nxeqXOCp4j/Xf+v0AUMZsUHVhnq8Oi5A
63ewA7SBp0c1eDh/sLfAl+RuvAFBTrL2TBSsT6vAMOBnIed8iLSnqLW6o+/LLuKf7y5Vg2HFySxfnwU+TjLAZMaXsIHjDNNOZt5OxE+YE5/Dit
YpXAAYiqi5FB9YZjl7M+Ch4FkxjY0XxujTXqvbtnnbUNYvKoABH4t5P6cvt2rhPu8inP4Sklyb6k+hDBZksEneligLUNEZrkiwyZNmQIrhQDmv
f0m1TxmCkyVnazdw0Dxyf7D7aYxw4GuSwCzbMn2nYybE4X2ZDnAa+wJtjmdbdRvy9qMin+/8f2ZH++prjyM0in7rAG+mErGNR+uvOxYyrDIaYU
PxaG7hcHtd/15y2cPHKNEQZ9ECV8q6fa/gUjlqHW73wCKrafNTEujC/MjlFezpoagnBIxWwrHeN2ay6uOLJOUcSH3O+iqg6jRCgIwfF3GgwLzs
PD/mNVqTwkIZXXLUKVgaCFxfw2QrcuqpFIsv9EBVVsmDtXnEyQA0kllB1JYhvEthxO/E1AQXiVtfDyVbRW0XWFDuuZX2nL0X9+LxSNzmnRxKob
zpkMsDsjqTx4AiB9hsbqACsUo8iZOsziusJY3ZHmA0xgOX02ysBMfp4wa0S5TFsR1KbTIvSkWQDre0qhaMp8unE5ItIge2DV+60qR107u4Zuoz
9EHulmu1h1XPF3cdEibe80xn9p8GiWVqdPktTtkGJoYiZ8TorM+AY8X886RaFxDWaKpks6CD51e82Naew3LHtYJimu6mKVzbPBgGYbxPseXrKD
bEqXrYzuMEwvI39bQwLJQ/+0kK3kp9K/yClGCrx5eVzQb6DP3S4F30u8PLFvebi6EoXJUv2d9Ezyv164fsuYMX4YA0fj0A8F7TOBRjWNwa65qO
wfOeWOoepfS/7HSX1LnRMsNdgmC/ENQcaKUsbiwwWaIGL9W0NFj59GBR/y1eOjqsgJZztLDsIEE+Vz9cDkl3in1WIvSRbS1RpyHnJhqMr+nFGx
Tx8sYHgDSrJRAqZJ+ZaspBzK+2f2j8fRGj9L0fXTYEIlk+EBRVd1HeNXVESxYhr11bsEkr85hAKwAT6JC5iemhv9wnQO5TTTRxWR2hNPYVfFFt
LyJPsiD8R+xMQ4LIdD5vhIrXirZQCQ8l//JSKthpBCMIqKvg0BSL2c6ILUHlE1CHbiG4Mdv17lhO+jsaTPdw7IwSVXb2AMtQs5aZAJxRWNXsDC
1MMWVWvW7PVJC4hXKvx+PJp6u0hNMk5yIv7mLW4gALK6N3jMEnqWg/beMAhFYm20JyaHoblz+1udY9WnzQXNBAR1C9M8ydmbK69UpuO1tbbI+1
nGDngiCcuezbX/OkhxfOaT0Pi0MYjNLJwUDsoNvpAo0haO/p1nCC3hwbbYCpic1ozdmqapBWYWV0isft5mKogKvABJj80eV/PBUtfcQ2yWKGke
xo9hun8hN4upMwItvpsxnHlLHSJyww/zakpKdQY7IZK4iKURPHK4IYH8l3i0ZF0W32/0vQHvxzM/xEBBuTRwN4Vati22928zJFGSfppVccYFiL
JiW8od40Ic1tdAmEXtK3tjKemgecGX1AVg7nx/gfME+DO/ZJYNxMcSwooue+Woc5lp5aJpZ5pL5ug8CjzTCnREedrYLJmcYg3KY/7qDf5trRbo
UoQqHAMVUp71It2rbionCM8/qTStzwWvywQ7gCjpUxMwrttNRpUSMQNHNK+awU2gP/woTDGS51iQOCGYGvNj9KGbhMqii8vk6A7evisxRGzY+m
+Q1BWm79vVIB8Imkxjhro4GnT6R10qnPQxifLDfJrGbAvI/wB0i7tOX+Vmxbc1g9UybL9xuY2UAY3mA+r1MG3JLEjK28jzhGON2q3MKWoex3Up
urTysYbM4zbualVl4iJ0teBOKyEu1xA2zLCe/H21+kyKeAwzcFoC7K+4U92pdzVvdCyaFx7Doz0iQ5Q1J1gCNN/FGR3XbNzVws4a9crWb3LZ69
7Jv8BokPg4iyIJEJwSNHofmrEVt2QoRt5Utee62V6dQwyQQ0BO5eGIHMSQ6cHQttcT3s/ldSO5/qjL1diNy1a8fRGT5UolnlFU7jVj9d+EXNcI
SB5Vi0wNizjcU6VZoeuRhhmN+/c4W3JW/UDRSlN9j0LgOFCT6ytI3MYHms1pCQVXX3+lwROqJuHQhsfVfh1SqB3Gf3OEprqL4CIG0OL2doqF5J
91mnue3+6hEbsLxNRNop/Dr5CsrVh2YSt3HZuPXLRruM7X2Y2o7g3xDkUJAaQMgia8B4pATD9SgEHqJO+cd4zcY9mH6I74ZdNi9M1vz6S1glIQ
ffBXvLpzOAeU0QPA8DrqbKpG7a7J378pj10E2/4sRI44IH794j6wgRuEYJtbOtuA5F4Edfr78skCIb0ROEsMhXPwC/ddsqiUhCLd+3Ddwhrj78
5Idkhk9a4jkNOC+UzlTn8w3ACvnMzOeCSQ7u9TjaUOmNGkNS8FJIKskyHgyYuxNQ9GJymcepVnMgrV7Rmo+fCYk8qAETRgDA2Kua3szrHrVwn7
AywmZHsXtQlAe5U2P/5CAuRt4momjFh7lCrWdJkMkLVQYzRWX085lCW7RuqTdi+SdQkbUNlC2PRrn492hsOXdqt7ejUypQB6yfZAk6MXnrJWjf
ahelmkvyTP6eIp75PcQvMWjB6MJxwzVqhDDjnKi9g9uZiqUzKghDB1O70NU++RiHTJivCb4FU0B+c+1PTP6KJ4idEE0CMLo5/1bjtBWjfpoij7
OWyZXJuyaC2uggMNugEMU4sfXZ51tjDtfEs9y/0peCDbCsoiW1Dk6ZNZ7bB3ZmCtpiFrVX5JLqyla1VOP8eOKzL1KflK14YXnPSj87kUza5O2h
8kv83JuQLEscMs5eBU5QFyzo+8DDZ6QJYVGPDvrgpnrqq7HZ74cWNbye3jy96lWSYvTyxkOW8Y2MkgOERXPm8ydFl07FYz2jOA5zgF0EdZZUWJ
t+dwzR/QioJ0RkTK/p0dKYc9TqzJ+AkYM1siUgwSTMNsHF+hw3/ClGqDwxMjc553t5hLLFCOHFEmoGsA4Xe0ONS/JA4+d4C/CIGyB8DpvM2kLb
aMgFHQdaDu5+7pmjyGDTo3RZ467uAOeo4p/jUFEvuc6Q7PX8952zFWT2HQvBGlwgeujaFsdoxD8s9hL+dP+Ci4F7LNv314Gh8ePYj06Dn9heig
th2K9mUl1uB9MGaWfz+mmJ3TdjMrnEqmT8FwZhHasDMcOygIelPHtrkjI0WME2QCPQAjMclDwyYjdZbTFHnlkKLkx/0o3Q2T9t1opwPK3AsFCy
+qq+C21SFHSmxzKczdVFf6XTUbl23IvcPtFk9L2JTqtFgWsyD7zzbVLcFhNAvTGJcrdL4P7ynyijEQWGcd1JmgV46BMoj2U9n9QmrbebDkcuhb
7oHo2vzBre0ATKBwSY1b2FBKgVMTqpvlcO/64sBv2EerLJQA1YzIFaaiSbXueWsGJQebmwnwNUFCfxQ6NqGNWZ4gQX66BIMOKHM55v2ccPpB7a
EouqIdvEZ4t4Wre3NcHX9v7KYOdfPE59d2+ShH5OGkCct9+63QYMPH8Ca4hTcYIrgtlv1flmC8pBLbqZFbL7TH8PMISYb3uPvENpppI7qktsQL
AHzj/1lUGWnKcSYlI3vZumXIAzrioGjcIZaVo5zCDo50TdMwKduO2p6TpT1A+RrbmQttA5k2acuHqV5jjkl8vHz40s6fMkiAdhUSwrw3Pqs1eo
Jj47GE1qGHOAycel4X2PieMjiBoC3gICm3hdkbm4/gwrg7FE4mPecGailuKH+u3v6GRTkf2QpuF64jqa6mOXZ7mkqaevFtK2JueoMFIZeNCMp+
pQbkeftxe9N9ylPhUlAfReVTSJpVCNKTq3wxSAFnbbavPQLjY2e3WpsOW/h3RHl031oCtzZN1FaGo5bBoyLwYg3j1Hx8CKzzhGs2Rvw4b9UiVa
D+VCblzPtYhDB+GxaI7ddtmyWW86mR8qwggdwgKKuTGC9BP6fa31TlLU8GfNR/H87ZeCQJts6p8hoiyOC9xB1hLJ/ywufGRZAn2zhYZUoFXrSp
0YLzf7WTAVBdEIqYJSdPvozoPM9VKHdcapuZZbK2G4fZGUjg==
"""))

SHA256_K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5]
SHA256_FUNCTION = {
    "functions": [
        {
            "start": "0x1000",
            "name": "sub_1000",
            "constants": [{"value": hex(value), "width": 4, "address": "0x1000"} for value in SHA256_K],
            "ops": [{"op": "ror", "amount": 6, "width": 4}, {"op": "ror", "amount": 11, "width": 4},
                    {"op": "ror", "amount": 25, "width": 4}, {"op": "rol", "amount": 30, "width": 4}],
        },
        {"start": "0x2000", "name": "noise", "constants": [{"value": "0x1", "width": 4, "address": "0x2000"}]},
    ],
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [SCAN, SCORE, IDENTIFY]
    requirements = {SCAN: RAW_BYTES, SCORE: BN_ANALYSIS, IDENTIFY: NONE}
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "crypto-finder" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == requirements[spec.name]
        assert bool(spec.bn_sources) is (spec.requirement == BN_ANALYSIS)
    assert "path" in adapter.TOOLS[0].input_schema["required"]
    assert "analysis" in adapter.TOOLS[1].input_schema["required"]
    assert adapter.PLUGIN_ID == "crypto-finder" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["crypto-finder"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "crypto-finder.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "crypto-finder.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/crypto-finder", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    assert registry.get(SCAN) is not None
    assert code(registry.dispatch(SCAN, {"path": path})) == "plugin_unavailable"
    assert code(registry.dispatch(SCORE, {"analysis": {"functions": []}})) == "plugin_unavailable"
    assert code(registry.dispatch(IDENTIFY, {"value": "0x428a2f98"})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# conformance: real output validates against each data_schema (enforced by the registry)
# ---------------------------------------------------------------------------


def test_scan_file_conformance(plugin_registry, tmp_path):
    registry = plugin_registry("crypto-finder")
    assert hashlib.sha256(SCAN_FIXTURE).hexdigest() == SCAN_FIXTURE_SHA
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    result = registry.dispatch(SCAN, {"path": path})
    data = ok(result)  # ok is True only when the data validated against SCAN_DATA
    assert data["format"] == "crypto-finder-report" and data["version"] == 1
    assert data["file"] == {"name": "sample.bin", "size": 8192, "sha256": SCAN_FIXTURE_SHA}
    assert data["settings"] == {"scan_pqc": True, "base": 0, "max_scan_bytes": None}
    assert data["functions"] == [] and data["skipped"] == {}
    families = {family for algorithm in data["algorithms"] for family in algorithm["families"]}
    assert {"aes", "sha256", "mlkem"} <= families
    page = data["tables"]
    assert page["total"] == 3 and page["returned"] == 3
    assert {table["source"] for table in page["items"]} == {"pattern"}
    assert {table["region"] for table in page["items"]} == {"raw"}
    assert {table["confidence"] for table in page["items"]} == {"high"}
    assert {table["name"] for table in page["items"]} == {"AES_SBOX", "SHA256_K", "MLKEM_ZETAS"}
    assert result["meta"]["bytes_read"] == 8192 and result["meta"]["truncated"] is False


def test_scan_file_pages_tables(plugin_registry, tmp_path):
    registry = plugin_registry("crypto-finder")
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    result = registry.dispatch(SCAN, {"path": path, "limit": 1})
    page = ok(result)["tables"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 1 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_scan_file_max_scan_bytes_caps_and_marks_truncated(plugin_registry, tmp_path):
    registry = plugin_registry("crypto-finder")
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    result = registry.dispatch(SCAN, {"path": path, "max_scan_bytes": 0x220})
    data = ok(result)
    assert data["settings"]["max_scan_bytes"] == 0x220
    # only the AES S-box (0x100 to 0x200) fits in the first 0x220 bytes; SHA256_K starts at 0x250
    assert data["tables"]["total"] == 1
    assert result["meta"]["truncated"] is True
    assert any("max_scan_bytes" in warning for warning in result["warnings"])


def test_scan_file_without_pqc(plugin_registry, tmp_path):
    registry = plugin_registry("crypto-finder")
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    data = ok(registry.dispatch(SCAN, {"path": path, "scan_pqc": False}))
    assert data["settings"]["scan_pqc"] is False
    # MLKEM_ZETAS is a catalog pattern too, so it is still found; the result stays valid
    assert data["tables"]["total"] == 3


def test_score_functions_conformance(plugin_registry):
    registry = plugin_registry("crypto-finder")
    result = registry.dispatch(SCORE, {"analysis": SHA256_FUNCTION})
    data = ok(result)  # ok is True only when the data validated against SCORE_DATA
    assert any(algorithm["id"] == "sha256" and algorithm["confidence"] == "high"
               for algorithm in data["algorithms"])
    page = data["functions"]
    assert page["total"] == 1  # the noise function has no evidence and is left out
    function = page["items"][0]
    assert function["start"] == "0x1000" and function["confidence"] == "high"
    claim = function["claims"][0]
    assert claim["families"] == ["sha256"] and claim["name"] == "SHA-256"
    assert "SHA256_K0" in claim["constants"] and claim["fingerprints"] and claim["labels"]
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_score_functions_empty_is_honest(plugin_registry):
    registry = plugin_registry("crypto-finder")
    data = ok(registry.dispatch(SCORE, {"analysis": {"functions": []}}))
    assert data["algorithms"] == [] and data["functions"]["total"] == 0


def test_score_functions_pages(plugin_registry):
    registry = plugin_registry("crypto-finder")
    functions = {"functions": [
        {"start": hex(0x1000 + 0x100 * i), "name": f"fn{i}",
         "constants": [{"value": hex(v), "width": 4, "address": hex(0x1000 + 0x100 * i)} for v in SHA256_K]}
        for i in range(3)
    ]}
    result = registry.dispatch(SCORE, {"analysis": functions, "limit": 2})
    page = ok(result)["functions"]
    assert page["total"] == 3 and page["returned"] == 2 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True


def test_score_functions_rejects_bad_analysis(plugin_registry):
    registry = plugin_registry("crypto-finder")
    extra = registry.dispatch(SCORE, {"analysis": {"functions": [], "xrefs": []}})
    assert code(extra) == "invalid_input"
    missing = registry.dispatch(SCORE, {"analysis": {"functions": [{"name": "x"}]}})
    assert code(missing) == "invalid_input" and "$.analysis.functions[0]" in missing["error"]["message"]
    bad_width = registry.dispatch(SCORE, {"analysis": {"functions": [
        {"start": "0x1000", "name": "x", "constants": [{"value": "0x1", "width": 3, "address": "0x1000"}]}]}})
    assert code(bad_width) == "invalid_input"


def test_identify_constant_conformance(plugin_registry):
    registry = plugin_registry("crypto-finder")
    result = registry.dispatch(IDENTIFY, {"value": "0x428a2f98"})
    data = ok(result)  # ok is True only when the data validated against IDENTIFY_DATA
    assert data["value"] == "0x428a2f98" and data["width"] is None
    pairs = {(match["family"], match["name"], match["variant"]) for match in data["matches"]}
    assert ("sha256", "SHA256_K0", "plain") in pairs
    half = next(match for match in data["matches"] if match["variant"] == "hi")
    assert half["family"] == "sha512" and half["width"] == 4 and half["partner"].startswith("0x")
    plain = next(match for match in data["matches"] if match["variant"] == "plain")
    assert plain["partner"] is None


def test_identify_constant_shared_value(plugin_registry):
    registry = plugin_registry("crypto-finder")
    data = ok(registry.dispatch(IDENTIFY, {"value": "0x5a827999", "width": 4}))
    assert data["width"] == 4
    families = {match["family"] for match in data["matches"]}
    assert {"md4", "sha1", "ripemd160"} <= families
    assert all(match["variant"] in {"plain", "negated", "byteswapped", "hi", "lo", "even", "odd"}
               for match in data["matches"])


def test_identify_constant_generic_value_has_no_matches(plugin_registry):
    registry = plugin_registry("crypto-finder")
    data = ok(registry.dispatch(IDENTIFY, {"value": 5}))
    assert data["matches"] == []


def test_identify_constant_rejects_value_too_wide(plugin_registry):
    registry = plugin_registry("crypto-finder")
    result = registry.dispatch(IDENTIFY, {"value": "0x100000000", "width": 4})
    assert code(result) == "invalid_input" and "does not fit" in result["error"]["message"]


# ---------------------------------------------------------------------------
# the catalog is an expensive pure precomputation, built once and reused
# ---------------------------------------------------------------------------


def test_catalog_is_built_once_and_reused(plugin_registry, monkeypatch):
    # build_catalog takes about half a second, so the adapter caches it per process and every later call
    # takes the cached value without rebuilding.  Two calls, one build.
    registry = plugin_registry("crypto-finder")
    catalog_mod = plugins.import_core("crypto-finder", "crypto_finder", "catalog")
    builds = []
    real_build = catalog_mod.build_catalog

    def counting_build():
        builds.append(1)
        return real_build()

    monkeypatch.setattr(catalog_mod, "build_catalog", counting_build)
    monkeypatch.setattr(adapter, "_CATALOG", {})
    first = ok(registry.dispatch(IDENTIFY, {"value": "0x428a2f98"}))
    second = ok(registry.dispatch(IDENTIFY, {"value": "0x5a827999", "width": 4}))
    assert len(builds) == 1  # the second call reused the cached catalog
    assert first["value"] == "0x428a2f98" and second["value"] == "0x5a827999"
    assert any(match["name"] == "SHA256_K0" for match in first["matches"])
    assert {match["family"] for match in second["matches"]} >= {"md4", "sha1"}


# ---------------------------------------------------------------------------
# defensive branches (stand-in core, as tests/adapters/test_go_recover.py does)
# ---------------------------------------------------------------------------


def stand_in(monkeypatch, module: str, attributes: dict):
    """Replace one crypto_finder core module with a namespace (the rest of the core stays real); return the real one."""
    real_import = plugins.import_core
    real = real_import("crypto-finder", "crypto_finder", module)
    namespace = SimpleNamespace(**attributes)

    def fake(plugin_id, pkg, name=""):
        if name == module:
            return namespace
        return real_import(plugin_id, pkg, name)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_scan_file_surfaces_core_scan_limits(plugin_registry, tmp_path, monkeypatch):
    # A tiny table-hit budget makes the real scan report a run-wide cap on the three-table fixture; the adapter
    # must mark the result truncated and copy every limit the core reached into the report and the warnings.
    registry = plugin_registry("crypto-finder")
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    real_scan = plugins.import_core("crypto-finder", "crypto_finder", "scan")

    def scan_bytes(data, catalog=None, base=0, budget=None, pqc=True):
        return real_scan.scan_bytes(data, catalog, base, real_scan.ScanBudget(total_hits=1), pqc)

    stand_in(monkeypatch, "scan", {"scan_bytes": scan_bytes, "ScanBudget": real_scan.ScanBudget})
    result = registry.dispatch(SCAN, {"path": path, "scan_pqc": False})
    data = ok(result)
    assert data["tables"]["total"] == 1  # only the first table is kept once the cap is hit
    assert [limit["name"] for limit in data["limits"]] == ["table-hits"]
    assert "more than 1 tables were found" in data["limits"][0]["detail"]
    assert result["meta"]["truncated"] is True
    assert any("more than 1 tables were found" in warning for warning in result["warnings"])


def test_scan_file_core_cancellation_becomes_timeout(plugin_registry, tmp_path, monkeypatch):
    # scan_bytes raising ScanCancelled past the deadline is reported as the precise timeout, not a raw crash.
    registry = plugin_registry("crypto-finder")
    path = write(tmp_path, "sample.bin", SCAN_FIXTURE)
    errors = plugins.import_core("crypto-finder", "crypto_finder", "errors")
    real_scan = plugins.import_core("crypto-finder", "crypto_finder", "scan")

    def scan_bytes(data, catalog=None, base=0, budget=None, pqc=True):
        while not current_context().should_stop():
            time.sleep(0.005)
        raise errors.ScanCancelled("cancelled while scanning for tables")

    stand_in(monkeypatch, "scan", {"scan_bytes": scan_bytes, "ScanBudget": real_scan.ScanBudget})
    result = registry.dispatch(SCAN, {"path": path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_score_functions_core_cancellation_becomes_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry("crypto-finder")
    code_mod = plugins.import_core("crypto-finder", "crypto_finder", "code")
    errors = plugins.import_core("crypto-finder", "crypto_finder", "errors")

    def analyze_functions(facts, catalog, should_cancel=None, progress=None):
        while not should_cancel():
            time.sleep(0.005)
        raise errors.ScanCancelled("cancelled while scoring functions")

    stand_in(monkeypatch, "code", {"FunctionFacts": code_mod.FunctionFacts, "analyze_functions": analyze_functions})
    result = registry.dispatch(SCORE, {"analysis": SHA256_FUNCTION}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_score_functions_core_parse_error_is_invalid_input(plugin_registry, monkeypatch):
    # A core ParseError while scoring is the caller's fault (bad facts), so it maps to invalid_input, wrapped.
    registry = plugin_registry("crypto-finder")
    code_mod = plugins.import_core("crypto-finder", "crypto_finder", "code")
    errors = plugins.import_core("crypto-finder", "crypto_finder", "errors")

    def analyze_functions(facts, catalog, should_cancel=None, progress=None):
        raise errors.ParseError("a constant table is corrupt")

    stand_in(monkeypatch, "code", {"FunctionFacts": code_mod.FunctionFacts, "analyze_functions": analyze_functions})
    result = registry.dispatch(SCORE, {"analysis": SHA256_FUNCTION})
    assert code(result) == "invalid_input"
    assert "invalid function facts: a constant table is corrupt" in result["error"]["message"]
