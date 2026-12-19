FROM alpine:3.20
RUN apk add --no-cache xvfb x11vnc
EXPOSE 5900
CMD ["sh", "-c", "Xvfb :0 -screen 0 800x600x16 & sleep 1; exec x11vnc -display :0 -passwd secret -forever -shared -rfbport 5900"]
