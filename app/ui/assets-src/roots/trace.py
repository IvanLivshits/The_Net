import cv2, numpy as np, sys
def trace(src,dst,crop_top=0):
    im=cv2.imread(src,0)[crop_top:,:]
    im=cv2.GaussianBlur(im,(0,0),1.2)
    m=(im<140).astype(np.uint8)*255
    H,W=m.shape
    inv=255-m; n,lab,st,_=cv2.connectedComponentsWithStats(inv,8)
    for i in range(1,n):
        x,y,w,h,a=st[i]
        if a<1200: m[lab==i]=255      # hatching inside the base
    m=cv2.morphologyEx(m,cv2.MORPH_OPEN,np.ones((3,3),np.uint8))
    n,lab,st,_=cv2.connectedComponentsWithStats(m,8)
    keep=np.zeros_like(m)
    for i in range(1,n):
        x,y,w,h,a=st[i]
        if a>20000 or (y<=2 and a>1500): keep[lab==i]=255   # the roots; drop specks
    m=keep; ys,xs=np.where(m>0); x0,x1,y1=max(xs.min()-20,0),min(xs.max()+20,W),min(ys.max()+20,H)
    m=m[:y1,x0:x1]; H,W=m.shape
    cs,_=cv2.findContours(m,cv2.RETR_CCOMP,cv2.CHAIN_APPROX_NONE)
    S=4.0; d=[]
    for c in cs:
        c=cv2.approxPolyDP(c,1.6,True).reshape(-1,2)
        if len(c)>=3: d.append('M'+' '.join(f'{x/S:.1f},{y/S:.1f}' for x,y in c)+'Z')
    svg=f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W/S:.0f} {H/S:.0f}"><path fill="currentColor" fill-rule="evenodd" d="{"".join(d)}"/></svg>'
    open(dst,'w').write(svg); print(dst,f'{W/S:.0f}x{H/S:.0f}',len(svg)//1024,'KB')
if __name__=='__main__': trace(sys.argv[1],sys.argv[2],int(sys.argv[3]) if len(sys.argv)>3 else 0)
